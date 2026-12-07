"""Alert state machine (SPEC 3.8).

* Grace: 10 min after HA start no alert opens (except disk_full >= 97 %) and nothing resolves.
* Baseline: the first evaluation after the grace period (after pairing) records every active
  problem in ``bl`` without alerting; it alerts only when the problem disappears and comes
  back, or gets worse (higher rank).
* Debounce: critical items are sent at once; others wait 120 s and share one envelope.
* Dedup: the same key at most once per 6 h, except resolved -> open after >= 1 h.
* Root cause: coordinator_lost / entry_failed of integration X suppresses dev_unavailable of X
  (sent once as ``X:*`` with a count and ``sup``).
* Resolution: sent without push, except a resolved critical (push normal, "back to normal").

The engine is synchronous and clock-free (``now_ms`` passed in) so it is easy to test.
State is a plain dict persisted in the state Store, so a restart does not resend open alerts.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import const as C
from . import grouping
from .rules import Condition


@dataclass
class OutgoingAlert:
    payload: dict[str, Any]
    push: str
    keys: list[str]


def new_state() -> dict[str, Any]:
    return {
        "open": {},
        "last_sent": {},
        "resolved_at": {},
        "baseline": {},
        "baseline_done": False,
        "history": [],
    }


class AlertEngine:
    def __init__(self, state: dict[str, Any] | None = None, rng: Callable[[int], bytes] = os.urandom) -> None:
        self.state = state if state is not None else new_state()
        for key, value in new_state().items():
            self.state.setdefault(key, value)
        self._rng = rng
        self._pending: list[dict[str, Any]] = []
        self._window_start: int | None = None
        self._immediate = False
        self.sent_count = 0

    # -- views used by snapshots / diagnostics -------------------------------------------
    @property
    def open_keys(self) -> list[str]:
        return sorted(self.state["open"])

    @property
    def baseline_keys(self) -> list[str]:
        return sorted(self.state["baseline"])

    @property
    def has_pending(self) -> bool:
        return bool(self._pending)

    # -- evaluation ------------------------------------------------------------------------
    def evaluate(self, conditions: dict[str, Condition], now_ms: int, grace_until: int, *, full: bool,
                 unavailable_by_domain: dict[str, int] | None = None) -> None:
        st = self.state
        in_grace = now_ms < grace_until
        open_ = st["open"]

        if not in_grace and not st["baseline_done"]:
            st["baseline"] = {k: c.rank for k, c in conditions.items() if not c.event and k not in open_}
            st["baseline_done"] = True
            for key, cond in conditions.items():
                if cond.event:
                    self._queue(grouping.item_from(cond, "open", full=full), cond, now_ms)
            return

        roots = grouping.root_causes(conditions, set(open_))
        for key, cond in conditions.items():
            if cond.event:
                self._queue(grouping.item_from(cond, "open", full=full), cond, now_ms)
                continue
            if in_grace and not (cond.t == "disk_full" and cond.rank >= 2):
                continue
            if key in open_:
                rec = open_[key]
                if cond.rank > rec["rank"]:  # worse: escalate regardless of dedup
                    rec.update(rank=cond.rank, sev=cond.sev, sent=True)
                    self._queue(grouping.item_from(cond, "open", full=full), cond, now_ms)
                elif cond.rank < rec["rank"]:
                    rec.update(rank=cond.rank, sev=cond.sev)
                continue
            if key in st["baseline"]:
                if cond.rank <= st["baseline"][key]:
                    continue
                del st["baseline"][key]  # got worse than when it was accepted
            if cond.t == "dev_unavailable" and cond.domain in roots:
                continue  # suppressed by the root cause
            send = self._may_send(key, now_ms)
            open_[key] = {"t": cond.t, "sev": cond.sev, "rank": cond.rank, "opened": now_ms, "sent": send}
            if send:
                item = grouping.item_from(cond, "open", full=full)
                self._queue(item, cond, now_ms)
                if cond.t in ("coordinator_lost", "entry_failed"):
                    n = (unavailable_by_domain or {}).get(cond.obj, 0)
                    if n:
                        agg = {"t": "dev_unavailable", "sev": C.SEV_INFO, "key": f"{cond.obj}:*", "st": "open",
                               "p": {"n": n}, "sup": key, "_push": C.PUSH_NONE}
                        self._pending.append(agg)

        if in_grace:
            return
        for key in [k for k in open_ if k not in conditions]:
            rec = open_.pop(key)
            st["resolved_at"][key] = now_ms
            if rec.get("sent"):
                t, _, obj = key.partition(":")
                item = grouping.resolved_item(t, obj, rec["sev"])
                self._pending.append(item)
                self._touch_window(now_ms, False)
        for key in [k for k in st["baseline"] if k not in conditions]:
            del st["baseline"][key]
        self._prune(now_ms)

    def client_report(self, cond: Condition, now_ms: int) -> None:
        self._pending.append(grouping.item_from(cond, "open", full=True))
        self._touch_window(now_ms, True)

    def accept_current(self, conditions: dict[str, Condition]) -> None:
        """'Accept current state' (re-baseline) on request."""
        self.state["baseline"] = {k: c.rank for k, c in conditions.items() if not c.event}
        self.state["baseline_done"] = True

    # -- sending ---------------------------------------------------------------------------
    def _may_send(self, key: str, now_ms: int) -> bool:
        last = self.state["last_sent"].get(key)
        if last is None or now_ms - last >= C.ALERT_DEDUP_S * 1000:
            return True
        resolved = self.state["resolved_at"].get(key)
        return resolved is not None and resolved >= last and now_ms - resolved >= C.ALERT_REOPEN_AFTER_RESOLVE_S * 1000

    def _queue(self, item: dict[str, Any], cond: Condition, now_ms: int) -> None:
        self._pending.append(item)
        self._touch_window(now_ms, item["sev"] == C.SEV_CRIT)

    def _touch_window(self, now_ms: int, immediate: bool) -> None:
        if self._window_start is None:
            self._window_start = now_ms
        if immediate:
            self._immediate = True

    def next_due(self) -> int | None:
        if not self._pending:
            return None
        if self._immediate:
            return self._window_start or 0
        return (self._window_start or 0) + C.ALERT_GROUP_WINDOW_S * 1000

    def flush(self, now_ms: int, *, force: bool = False) -> OutgoingAlert | None:
        due = self.next_due()
        if due is None or (not force and now_ms < due):
            return None
        items, self._pending = self._pending, []
        self._window_start, self._immediate = None, False
        payload, push, included = grouping.pack(items, now_ms, self._rng)
        keys = []
        for item in items:  # overflow items count as sent too: details are in the next snapshot
            if item["st"] == "open" and not item["key"].endswith(":*"):
                key = f"{item['t']}:{item['key']}"
                if item["t"] not in ("client_report", "ha_restarted"):
                    self.state["last_sent"][key] = now_ms
                keys.append(key)
        hist = self.state["history"]
        hist.append({"at": now_ms, "push": push, **{k: v for k, v in payload.items() if k != "v"}})
        del hist[:-20]
        self.sent_count += sum(1 for i in included if i["st"] == "open")
        return OutgoingAlert(payload, push, keys)

    def _prune(self, now_ms: int) -> None:
        horizon = now_ms - 7 * 86_400_000
        for name in ("last_sent", "resolved_at"):
            d = self.state[name]
            for key in [k for k, v in d.items() if v < horizon and k not in self.state["open"]]:
                del d[key]
