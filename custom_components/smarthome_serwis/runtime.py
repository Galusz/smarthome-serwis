"""AgentRuntime: scheduling of heartbeat, evaluation, snapshots and alerts (SPEC 3.8-3.10)."""

from __future__ import annotations

import asyncio
import logging
import random
from collections import deque
from datetime import datetime
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, EVENT_STATE_CHANGED
from homeassistant.core import CoreState, Event, HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.start import async_at_started
from homeassistant.util import dt as dt_util

from . import const as C
from .alerts import rules
from .alerts.engine import AlertEngine, OutgoingAlert
from .collector import CollectContext, Collected, collect
from .collector.tracker import SinceTracker
from .loghandler import LogStats, SmartHomeLogHandler
from .protocol.container import (
    KIND_ALERT,
    KIND_SNAPSHOT,
    MAX_DECOMPRESSED,
    ContainerError,
    Recipient,
    compress_and_pad,
    seal,
)
from .protocol.encoding import canonical_json
from .protocol.encoding import EncodingError, b64d
from .protocol.pairing import CareCard, DeviceList, PairingError, build_unpair, parse_card, parse_device_list
from .protocol.replay import Sender
from .repairs import async_clear_issue, async_raise_issue
from .snapshot import build_snapshot, content_hash
from .store import AgentStores
from .transport import Backoff, RelayAuthError, RelayClient, RelayError, RelayGone, RelayUnreachable

_LOGGER = logging.getLogger(__name__)


def now_ms() -> int:
    return int(dt_util.utcnow().timestamp() * 1000)


@callback
def state_change_filter(event_data: dict[str, Any]) -> bool:
    """Cheap @callback filter: only update.* changes and transitions to/from unavailable."""
    new, old = event_data.get("new_state"), event_data.get("old_state")
    entity_id: str = event_data.get("entity_id", "")
    if entity_id.startswith("update."):
        return True
    if new is None or old is None:
        return False
    return (new.state == "unavailable") != (old.state == "unavailable")


class AgentRuntime:
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, stores: AgentStores, keys: dict[str, Any]) -> None:
        self.hass = hass
        self.entry = entry
        self.stores = stores
        st = stores.state_data
        self.state = st
        self.agent_id: str = entry.data[C.CONF_AGENT_ID]
        self.relay_url: str = entry.data[C.CONF_RELAY_URL]
        self.token: str = keys["agent_token"]
        self.seed: bytes = b64d(keys["agent_seed"], expected_len=32)
        self.owner_sign_pub: bytes = b64d(st["owner_sign_pub"], expected_len=32)
        self.team_id: str = st["team_id"]
        self.dl: DeviceList = parse_device_list(b64d(st["dl"]), self.owner_sign_pub)
        self.card: CareCard | None = None
        if st.get("card"):
            try:
                self.card = parse_card(b64d(st["card"]), self.dl)
            except (PairingError, EncodingError):
                self.card = None
        self.client = RelayClient(async_get_clientsession(hass), self.relay_url)
        self.sender = Sender()
        self.engine = AlertEngine(st.setdefault("alerts", {}))
        self.tracker = SinceTracker(st.get("since"))
        st["since"] = self.tracker.data
        self.ctx = CollectContext(self.tracker, LogStats(), st.setdefault("backup", {}))
        self.log_handler = SmartHomeLogHandler()
        st.setdefault("mon", {})
        self.started_ms = now_ms()
        self.ha_started_ms: int | None = None
        self._ha_booting = True  # False when set up on an already running HA (reload, pairing)
        self.grace_until = self.started_ms + C.GRACE_PERIOD_S * 1000
        self.skew_s = 0
        self.connected_at: int | None = None
        self.last_snapshot_at: int | None = st.get("last_snapshot_at")
        self.last_full_at: int | None = st.get("last_full_at")
        self.last_hash: str | None = st.get("last_hash")
        self.last_sent_snapshot: dict[str, Any] | None = None
        self.last_error: str | None = None
        self.failures: deque[int] = deque(maxlen=500)
        # Persisted, so "relay unreachable for 24 h" survives HA restarts during the outage.
        ffa = st.get("first_failure_at")
        self.first_failure_at: int | None = ffa if isinstance(ffa, int) else None
        self._last_warning_at = 0
        self._last_loop_warning_at = 0
        self.loop_errors = 0
        self._outbox: deque[tuple[bytes, str]] = deque(maxlen=20)
        self._last_appended: tuple[bytes, str] | None = None  # newest outbox entry (report delivery result)
        self._last_rejected: tuple[bytes, str] | None = None
        self._send_lock = asyncio.Lock()
        self._backoff = Backoff()
        self._retry_at: int | None = None
        self._snapshot_force_at: int | None = None
        self._snapshot_force_inv = False
        self._wake = asyncio.Event()
        self._eval_requested = True
        self._first_eval_done = False
        self._ram_since: int | None = None
        self.last_collected: Collected | None = None
        self.last_conditions: dict[str, rules.Condition] = {}
        self.care_ended = False
        self.problem_text: Any = None
        self._unsubs: list[Any] = []
        self._eval_handle: asyncio.TimerHandle | None = None
        self._rand = random.Random()
        self._trim_warned = False

    # -- options -------------------------------------------------------------------------------
    @property
    def level(self) -> str:
        return self.entry.options.get(C.CONF_LEVEL, C.LEVEL_BASIC)

    @property
    def share_url(self) -> bool:
        return bool(self.entry.options.get(C.CONF_SHARE_URL, False))

    @property
    def paused(self) -> bool:
        return bool(self.entry.options.get(C.CONF_PAUSED, False))

    @property
    def connected(self) -> bool:
        return self.connected_at is not None and now_ms() - self.connected_at < C.CONNECTED_MAX_AGE_S * 1000

    @property
    def care_profile(self) -> rules.CareProfile:
        if self.card is None:
            return rules.CareProfile()
        return rules.CareProfile(self.card.care, frozenset(self.card.crit_dev), self.card.backup_external)

    def recipients(self) -> list[Recipient]:
        return [Recipient(d.dev_id, d.enc_pub) for d in self.dl.devices]

    @callback
    def options_changed(self) -> None:
        """Level / share / pause changed: send a snapshot soon (no reload, no new grace)."""
        self.request_snapshot(0, inventory=True)

    # -- lifecycle -----------------------------------------------------------------------------
    async def async_start(self) -> None:
        logging.getLogger().addHandler(self.log_handler)
        self._unsubs.append(self.hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, self._on_stop))
        self._unsubs.append(
            self.hass.bus.async_listen(EVENT_STATE_CHANGED, self._on_relevant_change, event_filter=state_change_filter)
        )
        # async_at_started fires at once on a running HA (reload, new pairing): that is not an HA restart.
        self._ha_booting = self.hass.state is not CoreState.running
        if not self._ha_booting:
            stored = self.state.get("ha_started_ms")
            self.ha_started_ms = stored if isinstance(stored, int) and stored <= self.started_ms else None
        self._unsubs.append(async_at_started(self.hass, self._on_started))
        self.entry.async_create_background_task(self.hass, self._heartbeat_loop(), f"{C.DOMAIN} heartbeat")
        self.entry.async_create_background_task(self.hass, self._work_loop(), f"{C.DOMAIN} work")

    async def async_stop(self) -> None:
        logging.getLogger().removeHandler(self.log_handler)
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        if self._eval_handle is not None:
            self._eval_handle.cancel()
            self._eval_handle = None
        await self.stores.async_close()

    @callback
    def _on_started(self, hass: HomeAssistant) -> None:
        if self._ha_booting:
            self.ha_started_ms = now_ms()
            self.state["ha_started_ms"] = self.ha_started_ms
            self.grace_until = self.ha_started_ms + C.GRACE_PERIOD_S * 1000
            self._bump_mon("restarts")
            self.stores.schedule_state_save(10)
        self.request_evaluation()

    @callback
    def _on_relevant_change(self, event: Event) -> None:
        self.request_evaluation(delay=C.EVENT_DEBOUNCE_S)

    async def _on_stop(self, event: Event) -> None:
        expect = C.GOING_DOWN_EXPECT_S
        for state in self.hass.states.async_all("update"):
            if state.attributes.get("in_progress") and state.entity_id.startswith("update.home_assistant_"):
                expect = C.GOING_DOWN_EXPECT_UPDATE_S
        if self.last_collected and any(u.get("prog") and u["k"] in ("core", "os") for u in self.last_collected.updates):
            expect = C.GOING_DOWN_EXPECT_UPDATE_S
        try:
            await self.client.going_down(self.token, expect, timeout=C.GOING_DOWN_TIMEOUT_S)
        except RelayError:
            pass

    # -- scheduling ----------------------------------------------------------------------------
    @callback
    def request_evaluation(self, delay: float = 0) -> None:
        if not delay:
            self._request_now()
        elif self._eval_handle is None:
            self._eval_handle = self.hass.loop.call_later(delay, self._request_now)

    @callback
    def _request_now(self) -> None:
        if self._eval_handle is not None:
            self._eval_handle.cancel()
            self._eval_handle = None
        self._eval_requested = True
        self._wake.set()

    @callback
    def request_snapshot(self, delay_s: float, *, inventory: bool = False) -> None:
        at = now_ms() + int(delay_s * 1000)
        if self._snapshot_force_at is None or at < self._snapshot_force_at:
            self._snapshot_force_at = at
        self._snapshot_force_inv |= inventory
        self._wake.set()

    async def _heartbeat_loop(self) -> None:
        await asyncio.sleep(self._rand.uniform(0, C.HEARTBEAT_START_DELAY_MAX_S))
        while not self.care_ended:
            try:
                next_s = await self.async_heartbeat()
            except Exception:  # noqa: BLE001 - the loop must outlive any bug or odd relay answer
                self._loop_error("heartbeat")
                next_s = C.HEARTBEAT_INTERVAL_S
            await asyncio.sleep(next_s + self._rand.uniform(-C.HEARTBEAT_JITTER_S, C.HEARTBEAT_JITTER_S))

    async def _work_loop(self) -> None:
        next_eval = 0
        while not self.care_ended:
            try:
                next_eval = await self._work_once(next_eval)
            except Exception:  # noqa: BLE001 - one failing evaluation must not stop monitoring
                self._loop_error("work")
                next_eval = now_ms() + C.EVALUATE_INTERVAL_S * 1000
                self._snapshot_force_at = None
                self._snapshot_force_inv = False
                await asyncio.sleep(C.LOOP_ERROR_PAUSE_S)

    async def _work_once(self, next_eval: int) -> int:
        t = now_ms()
        if t >= next_eval or self._eval_requested:
            self._eval_requested = False
            next_eval = now_ms() + C.EVALUATE_INTERVAL_S * 1000
            await self.async_evaluate()
        await self.async_flush_alerts()
        if self._snapshot_force_at is not None and now_ms() >= self._snapshot_force_at:
            await self.async_evaluate(force_snapshot=True)
        deadlines = [next_eval]
        for d in (self.engine.next_due(), self._snapshot_force_at, self._retry_at):
            if d is not None:
                deadlines.append(d)
        timeout = max(0.05, (min(deadlines) - now_ms()) / 1000)
        self._wake.clear()
        try:
            await asyncio.wait_for(self._wake.wait(), timeout)
        except TimeoutError:
            pass
        return next_eval

    def _loop_error(self, loop: str) -> None:
        """Log an unexpected error: full traceback at most once per 6 h, then DEBUG."""
        self.last_error = f"internal_{loop}"
        self.loop_errors += 1
        t = now_ms()
        if t - self._last_loop_warning_at > C.TRANSPORT_WARNING_EVERY_S * 1000:
            self._last_loop_warning_at = t
            _LOGGER.exception("Unexpected error in the %s loop; it keeps running", loop)
        else:
            _LOGGER.debug("Unexpected error in the %s loop", loop, exc_info=True)  # noqa: LOG014 - called from except

    # -- heartbeat -------------------------------------------------------------------------------
    def _uptime_s(self) -> int:
        base = self.ha_started_ms or self.started_ms
        return max(0, (now_ms() - base) // 1000)

    async def async_heartbeat(self) -> float:
        body = {
            "paused": self.paused,
            "uptime_s": self._uptime_s(),
            "agent_ver": C.AGENT_VERSION,
            "ha_ver": (self.last_collected.system.get("ver") if self.last_collected else None) or _ha_version(),
            "type": (self.last_collected.system.get("type") if self.last_collected else None) or "unknown",
        }
        try:
            resp = await self.client.heartbeat(self.token, body)
        except RelayGone:
            await self._care_ended()
            return C.HEARTBEAT_INTERVAL_S
        except RelayAuthError:
            self._failure("auth")
            async_raise_issue(self.hass, C.ISSUE_AUTH_FAILED)
            return C.HEARTBEAT_INTERVAL_S * 5
        except RelayError as err:
            self._failure(getattr(err, "reason", None) or err.code or f"http_{err.status}")
            if err.retry_after:
                return max(C.HEARTBEAT_INTERVAL_S, err.retry_after)
            return C.HEARTBEAT_INTERVAL_S
        if not isinstance(resp, dict):
            self._failure("bad_response")
            return C.HEARTBEAT_INTERVAL_S
        self._success()
        server_time = resp.get("server_time")
        if isinstance(server_time, int):
            self.skew_s = round((server_time - now_ms()) / 1000)
        await self._sync_team_documents(resp)
        async_dispatcher_send(self.hass, C.SIGNAL_UPDATED)
        next_s = resp.get("next_s", C.HEARTBEAT_INTERVAL_S)
        return float(next_s) if isinstance(next_s, (int, float)) and 30 <= next_s <= 600 else C.HEARTBEAT_INTERVAL_S

    async def _sync_team_documents(self, resp: dict[str, Any]) -> None:
        dlv = resp.get("dl_version")
        if isinstance(dlv, int) and dlv > self.dl.version:
            try:
                doc = await self.client.device_list(self.token)
                new = parse_device_list(b64d(doc["blob"]), self.owner_sign_pub)
                if new.version > self.dl.version:
                    self.dl = new
                    self.state["dl"] = doc["blob"]
                    self.stores.schedule_state_save(10)
            except (RelayError, ValueError, KeyError, TypeError):  # PairingError/EncodingError are ValueErrors
                _LOGGER.debug("device list refresh rejected", exc_info=True)
        cv = resp.get("card_version")
        if isinstance(cv, int) and cv > (self.card.version if self.card else 0):
            try:
                doc = await self.client.card(self.token)
                card = parse_card(b64d(doc["blob"]), self.dl)
                if self.card is None or card.version > self.card.version:
                    old_company = self.card.company if self.card else ""
                    self.card = card
                    if card.company != old_company:
                        self._company_renamed(old_company)
                    self.state["card"] = doc["blob"]
                    self.stores.schedule_state_save(10)
                    self.request_snapshot(5)
            except (RelayError, ValueError, KeyError, TypeError):
                _LOGGER.debug("care card refresh rejected", exc_info=True)

    @callback
    def _company_renamed(self, old_company: str) -> None:
        """Installer renamed the company: refresh the device manufacturer and the default entry title."""
        company = self.card.company if self.card else ""
        dev_reg = dr.async_get(self.hass)
        device = dev_reg.async_get_device(identifiers={(C.DOMAIN, self.agent_id)})
        if device is not None:
            dev_reg.async_update_device(device.id, manufacturer=company or C.DEFAULT_MANUFACTURER)
        if self.entry.title == entry_title(old_company):  # leave a title the user changed alone
            self.hass.config_entries.async_update_entry(self.entry, title=entry_title(company))

    def _success(self) -> None:
        self.connected_at = now_ms()
        if self.first_failure_at is not None:
            gap = (self.connected_at - self.first_failure_at) // 60_000
            self._bump_mon("offline_min_local", int(gap))
            self.first_failure_at = None
            self.state.pop("first_failure_at", None)
            self.stores.schedule_state_save(10)
        self.last_error = None
        async_clear_issue(self.hass, C.ISSUE_RELAY_UNREACHABLE)
        async_clear_issue(self.hass, C.ISSUE_AUTH_FAILED)

    def _failure(self, reason: str) -> None:
        t = now_ms()
        self.last_error = reason
        self.failures.append(t)
        if self.first_failure_at is None:
            self.first_failure_at = t
            self.state["first_failure_at"] = t
            self.stores.schedule_state_save(10)
        if t - self.first_failure_at > C.RELAY_UNREACHABLE_ISSUE_S * 1000:
            async_raise_issue(self.hass, C.ISSUE_RELAY_UNREACHABLE)
        if t - self._last_warning_at > C.TRANSPORT_WARNING_EVERY_S * 1000:
            self._last_warning_at = t
            _LOGGER.warning("Relay not reachable (%s); retrying", reason)
        else:
            _LOGGER.debug("Relay not reachable (%s)", reason)
        async_dispatcher_send(self.hass, C.SIGNAL_UPDATED)

    @property
    def fail_count_24h(self) -> int:
        horizon = now_ms() - 86_400_000
        return sum(1 for t in self.failures if t > horizon)

    async def _care_ended(self) -> None:
        self.care_ended = True
        async_raise_issue(self.hass, C.ISSUE_CARE_ENDED)
        async_dispatcher_send(self.hass, C.SIGNAL_UPDATED)

    # -- evaluation and snapshots ------------------------------------------------------------------
    def _bump_mon(self, key: str, n: int = 1) -> None:
        mon = self.state.setdefault("mon", {})
        month_start = _month_start_ms()
        if mon.get("from") != month_start:
            mon.clear()
            mon.update({"from": month_start, "restarts": 0, "bk_ok": 0, "bk_fail": 0, "alerts": 0, "offline_min_local": 0})
        mon[key] = mon.get(key, 0) + n

    async def async_evaluate(self, *, force_snapshot: bool = False) -> None:
        if self.care_ended:
            return
        self.log_flush()
        t = now_ms()
        self._bump_mon("alerts", 0)  # rolls the month over
        if self.paused:
            if force_snapshot or self.state.get("paused_sent") is not True:
                await self._send_snapshot(self._paused_payload(), inventory=False, t=t)
                self.state["paused_sent"] = True
            self._snapshot_force_at = None
            return
        self.state["paused_sent"] = False
        prev_backup = dict(self.ctx.backup_memory)
        c = await collect(self.hass, self.ctx, t, full_level=self.level == C.LEVEL_FULL, share_url=self.share_url)
        self.last_collected = c
        self._count_backups(prev_backup, c)
        mem = c.res.get("mem_pct")
        self._ram_since = self.tracker.observe("ram_high", mem is not None and mem > C.RAM_HIGH_PCT, t)
        conditions = rules.evaluate(c, self.care_profile, self._ram_since, t)
        if not self._first_eval_done:
            self._first_eval_done = True
            if self._ha_booting and self.ha_started_ms is not None and self._uptime_s() < C.HA_RESTARTED_UPTIME_S:
                cond = rules.ha_restarted(self._uptime_s())
                conditions[cond.key] = cond
        self.last_conditions = conditions
        unavailable_by: dict[str, int] = {}
        for d in c.devices.get("un", []):
            unavailable_by[d["d"]] = unavailable_by.get(d["d"], 0) + 1
        self.engine.evaluate(conditions, t, self.grace_until, full=self.level == C.LEVEL_FULL,
                             unavailable_by_domain=unavailable_by)
        self.stores.schedule_state_save()

        with_inv = force_snapshot and self._snapshot_force_inv or (
            self.last_full_at is None or t - self.last_full_at >= C.SNAPSHOT_FULL_INTERVAL_S * 1000)
        payload = self._payload(c, with_inv)
        digest = content_hash(payload)
        due = (
            force_snapshot
            or with_inv
            or (digest != self.last_hash and (self.last_snapshot_at is None
                                              or t - self.last_snapshot_at >= C.SNAPSHOT_MIN_INTERVAL_S * 1000))
            or (self.last_snapshot_at is not None
                and t - self.last_snapshot_at >= C.SNAPSHOT_KEEPALIVE_S * 1000)
        )
        if due:
            if await self._send_snapshot(payload, inventory=with_inv, t=t):
                self.last_hash = digest
                self.state["last_hash"] = digest
        if force_snapshot:
            self._snapshot_force_at = None
            self._snapshot_force_inv = False
        async_dispatcher_send(self.hass, C.SIGNAL_UPDATED)

    def _count_backups(self, prev: dict, c: Collected) -> None:
        bk = c.backup
        if not bk:
            return
        hist_prev = set(prev.get("ok_hist", []))
        if bk.get("ok") and prev and bk["ok"] not in hist_prev:
            self._bump_mon("bk_ok")
        if bk.get("streak", 0) > prev.get("streak", 0):
            self._bump_mon("bk_fail")

    def _agent_info(self) -> dict[str, Any]:
        return {"ver": C.AGENT_VERSION, "started": self.started_ms, "grace_until": self.grace_until, "skew_s": self.skew_s}

    def _paused_payload(self) -> dict[str, Any]:
        return {"v": C.SCHEMA_VERSION, "agent": self._agent_info(), "ha": {"ver": _ha_version()}, "paused": True}

    def _payload(self, c: Collected, with_inv: bool) -> dict[str, Any]:
        mon = dict(self.state.get("mon", {}))
        mon["alerts"] = mon.get("alerts", 0)
        return build_snapshot(
            c,
            level=self.level,
            agent=self._agent_info(),
            ha_started=self.ha_started_ms,
            baseline=self.engine.baseline_keys,
            open_keys=self.engine.open_keys,
            mon=mon,
            card_version=self.card.version if self.card else 0,
            paused=False,
            with_inventory=with_inv,
        )

    def _seal(self, kind: int, payload: dict[str, Any], padded: bytes | None = None) -> bytes:
        epoch, counter = self.sender.next()
        return seal(kind, payload, sid=self.agent_id, sign_seed=self.seed, epoch=epoch, counter=counter, ts=now_ms(),
                    recipients=self.recipients(), dlv=self.dl.version, padded=padded).envelope

    @staticmethod
    def _fit_snapshot(payload: dict[str, Any]) -> tuple[bytes, bool]:
        """Trim ``payload`` in place until it fits; returns (padded plaintext, anything cut).

        Order: inventory (resent every 6 h), log templates, then the long lists. Raises
        ContainerError only if even the trimmed payload does not fit.
        """
        steps = [lambda p: p.get("dev", {}).pop("inv", None) is not None, _drop_log_templates]
        steps += [lambda p, n=n: _cap_lists(p, n) for n in (200, 50, 10, 0)]
        trimmed = False
        for step in [None, *steps]:
            if step is not None and step(payload):
                trimmed = True
            try:
                return _pad_snapshot(payload), trimmed
            except ContainerError:
                continue
        raise ContainerError("snapshot does not fit even after trimming")

    async def _send_snapshot(self, payload: dict[str, Any], *, inventory: bool, t: int) -> bool:
        padded, trimmed = self._fit_snapshot(payload)
        if trimmed and not self._trim_warned:
            self._trim_warned = True  # once per run: the size rarely changes, a warning every 5 min is noise
            _LOGGER.warning("Snapshot too large for the relay; sending it shortened (inventory or lists cut)")
        env = self._seal(KIND_SNAPSHOT, payload, padded=padded)
        try:
            await self.client.snapshot(self.token, env)
        except RelayGone:
            await self._care_ended()
            return False
        except RelayError as err:
            self._failure(getattr(err, "reason", None) or err.code or f"http_{err.status}")
            return False
        self.last_sent_snapshot = payload
        self.last_snapshot_at = t
        self.state["last_snapshot_at"] = t
        if inventory:
            self.last_full_at = t
            self.state["last_full_at"] = t
        async_dispatcher_send(self.hass, C.SIGNAL_UPDATED)
        return True

    # -- alerts ------------------------------------------------------------------------------------
    async def async_flush_alerts(self, *, force: bool = False) -> None:
        if self.paused:
            return
        t = now_ms()
        out: OutgoingAlert | None = self.engine.flush(t, force=force)
        if out is not None:
            self._bump_mon("alerts", sum(1 for i in out.payload["it"] if i["st"] == "open"))
            self._last_appended = (self._seal(KIND_ALERT, out.payload), out.push)
            self._outbox.append(self._last_appended)
            self.stores.schedule_state_save(30)
        if not self._outbox or (self._retry_at is not None and t < self._retry_at and not force):
            return
        if self._send_lock.locked():
            return  # the running sender drains the queue, including what was just appended
        async with self._send_lock:
            while self._outbox:
                item = self._outbox[0]
                env, push = item
                try:
                    await self.client.alert(self.token, env, push)
                except RelayGone:
                    await self._care_ended()
                    return
                except RelayError as err:
                    if isinstance(err, RelayUnreachable) or err.status == 429:
                        self._failure(getattr(err, "reason", None) or err.code)
                        delay = err.retry_after or self._backoff.next_delay()
                        self._retry_at = now_ms() + int(delay * 1000)
                        return
                    _LOGGER.debug("alert rejected by relay: %s", err)
                    self._last_rejected = item
                    self._drop(item)  # 4xx other than 429: never succeeds, drop
                    continue
                self._drop(item)
                self._backoff.reset()
                self._retry_at = None
                self.request_snapshot(C.SNAPSHOT_AFTER_ALERT_S)

    def _drop(self, item: tuple[bytes, str]) -> None:
        """Remove exactly the entry that was sent; appends meanwhile may have evicted it (maxlen)."""
        if self._outbox and self._outbox[0] is item:
            self._outbox.popleft()

    async def async_client_report(self, message: str, source: str) -> str:
        """Queue the client's report and try to send it now.

        Returns ``sent`` (the relay accepted it), ``queued`` (kept in the outbox,
        retried later), ``failed`` (the relay rejected it) or ``ended`` (care ended).
        """
        cond = rules.client_report(message, source, self.care_profile)
        self.engine.client_report(cond, now_ms())
        self._last_appended = None
        await self.async_flush_alerts(force=True)
        item = self._last_appended
        if self.care_ended:
            return "ended"
        if item is None or any(x is item for x in self._outbox):
            return "queued"
        if self._last_rejected is item:
            return "failed"
        return "sent"

    def log_flush(self) -> None:
        counts, exc, tpl = self.log_handler.drain()
        self.ctx.log_stats.ingest(now_ms() // 60_000, counts, exc, tpl)

    # -- unpair -----------------------------------------------------------------------------------
    async def async_unpair(self) -> bool:
        epoch, counter = self.sender.next()
        env = build_unpair(agent_id=self.agent_id, agent_seed=self.seed, epoch=epoch, counter=counter, ts=now_ms())
        try:
            await self.client.unpair(self.token, env, timeout=C.UNPAIR_TIMEOUT_S)
        except RelayError:
            return False
        return True


_CAPPED_LISTS = (("dev", "un"), (None, "bat"), (None, "upd"), (None, "rep"), (None, "ent"), (None, "cert"))


def _pad_snapshot(payload: dict[str, Any]) -> bytes:
    """Compressed + padded snapshot plaintext; ContainerError when over the relay or Manager limits."""
    raw = canonical_json(payload)
    if len(raw) > MAX_DECOMPRESSED:  # Manager refuses to decompress more than this
        raise ContainerError("snapshot JSON over the decompression limit")
    return compress_and_pad(KIND_SNAPSHOT, raw)


def _drop_log_templates(payload: dict[str, Any]) -> bool:
    cut = False
    for section in (payload.get("log") or {}).values():
        if isinstance(section, dict) and section.pop("tpl", None) is not None:
            cut = True
    return cut


def _cap_lists(payload: dict[str, Any], n: int) -> bool:
    cut = False
    for outer, key in _CAPPED_LISTS:
        holder = payload.get(outer) if outer else payload
        if isinstance(holder, dict) and isinstance(holder.get(key), list) and len(holder[key]) > n:
            holder[key] = holder[key][:n]
            cut = True
    return cut


def entry_title(company: str) -> str:
    return f"SmartHome Serwis ({company or 'instalator'})"


def _ha_version() -> str:
    from homeassistant.const import __version__  # noqa: PLC0415

    return __version__


def _month_start_ms() -> int:
    local = dt_util.now()
    start = datetime(local.year, local.month, 1, tzinfo=local.tzinfo)
    return int(start.timestamp() * 1000)
