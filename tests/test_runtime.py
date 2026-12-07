"""Runtime against the fake relay: snapshots, alerts, heartbeat, documents, failures (SPEC 3.8-3.10)."""

from __future__ import annotations

from datetime import timedelta

from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis import runtime as R
from custom_components.smarthome_serwis.protocol import container as Cn
from tests.helpers import add_device, add_entity, add_entry

MIN = timedelta(minutes=1)
# Captured before the ``no_loops`` fixture patches them away.
REAL_WORK_LOOP = R.AgentRuntime._work_loop
REAL_HEARTBEAT_LOOP = R.AgentRuntime._heartbeat_loop


def _devices(hass, n=2, unavailable=True, name="Czujnik zalania kuchnia", prefix=""):
    zha = add_entry(hass, "zha")
    devs = []
    for i in range(n):
        d = add_device(hass, zha, f"{prefix}dev{i}", name=f"{name} {i}")
        add_entity(hass, zha, "binary_sensor", f"{prefix}leak{i}", "unavailable" if unavailable else "off", device=d)
        devs.append(d)
    return devs


async def test_first_evaluation_sends_basic_snapshot(hass, loaded_entry, relay, freezer):
    _devices(hass)
    freezer.tick(31 * MIN)
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()
    assert len(relay.snapshots) == 1
    snap = relay.open_last_snapshot()
    assert snap["v"] == 1 and snap["lvl"] == "basic" and snap["paused"] is False
    assert snap["agent"]["ver"] == C.AGENT_VERSION and snap["agent"]["grace_until"] == rt.grace_until
    assert {u["mf"] for u in snap["dev"]["un"]} == {"LUMI"} and len(snap["dev"]["un"]) == 2
    assert "name" not in snap["dev"]["un"][0] and "inv" in snap["dev"]  # first snapshot carries inventory
    assert all("name" not in d for d in snap["dev"]["inv"])
    assert "Czujnik" not in str(snap)
    # the second device of the team decrypts too
    assert relay.team.open(relay.snapshots[-1], relay.agent_sign_pub, 1).payload["v"] == 1
    hdr = Cn.parse(relay.snapshots[-1]).header
    assert hdr["sid"] == rt.agent_id and hdr["dlv"] == 1 and len(hdr["r"]) == 2


async def test_full_level_names_and_level_change_snapshot(hass, loaded_entry, relay, freezer):
    _devices(hass, 1)
    freezer.tick(31 * MIN)
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()
    hass.config_entries.async_update_entry(loaded_entry, options={**loaded_entry.options, C.CONF_LEVEL: C.LEVEL_FULL})
    await hass.async_block_till_done()
    assert rt._snapshot_force_at is not None
    await rt.async_evaluate(force_snapshot=True)
    snap = relay.open_last_snapshot()
    assert snap["lvl"] == "full" and snap["dev"]["un"][0]["name"] == "Czujnik zalania kuchnia 0"
    assert snap["dev"]["inv"][0]["name"].startswith("Czujnik")


async def test_snapshot_rate_limits(hass, loaded_entry, relay, freezer):
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()
    await rt.async_evaluate()
    assert len(relay.snapshots) == 1  # unchanged content
    _devices(hass, 1)
    freezer.tick(31 * MIN)  # content changed and > 15 min passed
    await rt.async_evaluate()
    assert len(relay.snapshots) == 2
    first = relay.open_last_snapshot()
    assert "inv" not in first["dev"]
    hass.states.async_set("binary_sensor.zha_leak0", "off")
    freezer.tick(5 * MIN)
    await rt.async_evaluate()
    assert len(relay.snapshots) == 2  # changed, but < 15 min since the last one
    freezer.tick(11 * MIN)
    await rt.async_evaluate()
    assert len(relay.snapshots) == 3
    freezer.tick(timedelta(hours=6))
    await rt.async_evaluate()
    assert "inv" in relay.open_last_snapshot()["dev"]  # every 6 h with inventory


async def test_grace_baseline_then_alert_with_push(hass, loaded_entry, relay, team, freezer):
    rt = loaded_entry.runtime_data
    devs = _devices(hass, 2, unavailable=False)
    old = _devices(hass, 1, unavailable=True, name="Stary czujnik", prefix="old")  # broken before pairing
    freezer.tick(31 * MIN)
    await rt.async_evaluate()  # still in the grace window? no: grace was 10 min -> baseline now
    assert rt.engine.state["baseline_done"]
    assert rt.engine.baseline_keys == []  # old device is unavailable 31 min < 2 h: not a problem yet
    freezer.tick(timedelta(hours=2))
    await rt.async_evaluate()
    await rt.async_flush_alerts(force=True)
    assert len(relay.alerts) == 1 and relay.alerts[0][1] == "none"  # info: no push
    # a critical device from the care card goes down
    from custom_components.smarthome_serwis.collector.devices import short_id

    team.card["crit_dev"] = [short_id(devs[0].id)]
    team.card_version = 2
    await rt.async_heartbeat()
    assert rt.card.version == 2 and rt.card.crit_dev == (short_id(devs[0].id),)
    hass.states.async_set("binary_sensor.zha_leak0", "unavailable")
    freezer.tick(31 * MIN)
    await rt.async_evaluate()
    assert rt.engine.next_due() is not None
    await rt.async_flush_alerts()
    assert len(relay.alerts) == 1  # waits for the 120 s group window
    freezer.tick(2 * MIN)
    await rt.async_flush_alerts()
    env, push = relay.alerts[-1]
    assert push == "normal"
    alert = team.open(env, relay.agent_sign_pub).payload
    item = alert["it"][0]
    assert item["t"] == "dev_unavailable" and item["key"] == short_id(devs[0].id) and item["sev"] == "warn"
    assert len(env) <= 2048
    assert rt._snapshot_force_at is not None  # snapshot 30 s after the alert
    assert old


async def test_coordinator_lost_is_immediate_and_high(hass, loaded_entry, relay, team, freezer):
    from homeassistant.config_entries import ConfigEntryState

    rt = loaded_entry.runtime_data
    freezer.tick(11 * MIN)
    await rt.async_evaluate()  # baseline (empty)
    zha = add_entry(hass, "zha")
    zha.mock_state(hass, ConfigEntryState.SETUP_RETRY)
    await rt.async_evaluate()
    freezer.tick(11 * MIN)
    await rt.async_evaluate()
    await rt.async_flush_alerts()
    env, push = relay.alerts[-1]
    assert push == "high"
    assert team.open(env, relay.agent_sign_pub).payload["it"][0]["t"] == "coordinator_lost"
    zha.mock_state(hass, ConfigEntryState.NOT_LOADED)


async def test_ha_restarted_info_on_first_evaluation(hass, loaded_entry, relay, team):
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()
    await rt.async_flush_alerts(force=True)
    alert = team.open(relay.alerts[-1][0], relay.agent_sign_pub).payload
    assert alert["it"][0]["t"] == "ha_restarted" and relay.alerts[-1][1] == "none"


async def test_heartbeat_and_device_list_update(hass, loaded_entry, relay, team):
    rt = loaded_entry.runtime_data
    next_s = await rt.async_heartbeat()
    assert next_s == 60 and rt.connected
    hb = relay.heartbeats[-1]
    assert hb["paused"] is False and hb["agent_ver"] == C.AGENT_VERSION and "uptime_s" in hb and "type" in hb
    new_dev = team.add_device()
    await rt.async_heartbeat()
    assert rt.dl.version == 2 and len(rt.recipients()) == 3
    await rt.async_evaluate(force_snapshot=True)
    assert team.open(relay.snapshots[-1], relay.agent_sign_pub, 2).payload["v"] == 1
    assert new_dev.dev_id in {r["d"] for r in Cn.parse(relay.snapshots[-1]).header["r"]}


async def test_forged_device_list_is_ignored(hass, loaded_entry, relay, team):
    from tools.fake_manager import FakeTeam

    rt = loaded_entry.runtime_data
    attacker = FakeTeam()
    attacker.dl_version = 9
    relay.team.dl_bytes = attacker.dl_bytes  # relay serves a list signed by another owner
    relay.dl_version_reported = 9
    await rt.async_heartbeat()
    assert rt.dl.version == 1


async def test_relay_unreachable_24h_creates_repair(hass, loaded_entry, relay, freezer):
    rt = loaded_entry.runtime_data
    relay.fail = "down"
    await rt.async_heartbeat()
    assert not rt.connected and rt.last_error
    issues = ir.async_get(hass)
    assert issues.async_get_issue(C.DOMAIN, C.ISSUE_RELAY_UNREACHABLE) is None
    freezer.tick(timedelta(hours=25))
    await rt.async_heartbeat()
    assert issues.async_get_issue(C.DOMAIN, C.ISSUE_RELAY_UNREACHABLE) is not None
    relay.fail = None
    await rt.async_heartbeat()
    assert issues.async_get_issue(C.DOMAIN, C.ISSUE_RELAY_UNREACHABLE) is None
    assert rt.state["mon"]["offline_min_local"] >= 25 * 60


async def test_gone_and_auth(hass, loaded_entry, relay):
    rt = loaded_entry.runtime_data
    relay.fail = "auth"
    await rt.async_heartbeat()
    assert ir.async_get(hass).async_get_issue(C.DOMAIN, C.ISSUE_AUTH_FAILED)
    relay.fail = "gone"
    await rt.async_heartbeat()
    assert rt.care_ended and ir.async_get(hass).async_get_issue(C.DOMAIN, C.ISSUE_CARE_ENDED)


async def test_alert_retry_with_backoff(hass, loaded_entry, relay, freezer):
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()  # ha_restarted event queued
    relay.fail = "down"
    await rt.async_flush_alerts(force=True)
    assert len(rt._outbox) == 1 and rt._retry_at is not None
    relay.fail = None
    await rt.async_flush_alerts()
    assert len(relay.alerts) == 0  # retry time not reached
    freezer.tick(MIN)
    await rt.async_flush_alerts()
    assert len(relay.alerts) == 1 and not rt._outbox


async def test_going_down(hass, loaded_entry, relay):
    rt = loaded_entry.runtime_data
    await rt._on_stop(None)
    assert relay.going_down[-1] == {"expect_s": 600}
    hass.states.async_set("update.home_assistant_core_update", "on", {"in_progress": True})
    await rt._on_stop(None)
    assert relay.going_down[-1] == {"expect_s": 1800}


async def test_paused_sends_minimal_snapshot_and_no_alerts(hass, loaded_entry, relay):
    rt = loaded_entry.runtime_data
    hass.config_entries.async_update_entry(loaded_entry, options={**loaded_entry.options, C.CONF_PAUSED: True})
    await rt.async_evaluate()
    snap = relay.open_last_snapshot()
    assert snap["paused"] is True and set(snap) == {"v", "agent", "ha", "paused"}
    await rt.async_heartbeat()
    assert relay.heartbeats[-1]["paused"] is True
    rt.engine.client_report(__import__("custom_components.smarthome_serwis.alerts.rules", fromlist=["x"]).client_report(
        "x", "button", rt.care_profile), 0)
    await rt.async_flush_alerts(force=True)
    assert relay.alerts == []
    await rt.async_evaluate()
    assert len(relay.snapshots) == 1  # paused snapshot sent once


async def test_month_counters(hass, loaded_entry):
    rt = loaded_entry.runtime_data
    mon = rt.state["mon"]
    assert mon["restarts"] == 1 and mon["from"] <= int(dt_util.utcnow().timestamp() * 1000)


async def test_work_loop_survives_unexpected_errors(hass, loaded_entry, relay, monkeypatch):
    """A bug in one evaluation (or an oversize snapshot) must not stop monitoring until HA restarts."""
    import asyncio

    rt = loaded_entry.runtime_data
    calls = []
    real_evaluate = rt.async_evaluate

    async def flaky(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise RuntimeError("collector bug")
        await real_evaluate(**kw)

    monkeypatch.setattr(rt, "async_evaluate", flaky)
    monkeypatch.setattr(C, "LOOP_ERROR_PAUSE_S", 0)
    task = hass.async_create_background_task(REAL_WORK_LOOP(rt), "test work loop")
    for _ in range(200):
        await asyncio.sleep(0.01)
        if len(calls) == 1:
            rt.request_evaluation()  # next regular evaluation (normally 5 min later)
        if len(calls) >= 2 and relay.snapshots:
            break
    rt.care_ended = True
    rt._wake.set()
    task.cancel()
    assert len(calls) >= 2 and relay.snapshots, "loop stopped after the first error"
    assert rt.loop_errors == 1 and rt.last_error == "internal_work"


async def test_heartbeat_loop_survives_non_json_answer(hass, loaded_entry, relay, monkeypatch):
    import asyncio

    rt = loaded_entry.runtime_data
    answers = iter([b"<html>proxy error</html>", None])
    real = rt.client.heartbeat

    async def odd(token, body):
        try:
            return next(answers)
        except StopIteration:
            return await real(token, body)

    real_sleep = asyncio.sleep

    async def no_sleep(_s):
        await real_sleep(0)

    monkeypatch.setattr(rt.client, "heartbeat", odd)
    monkeypatch.setattr(R.asyncio, "sleep", no_sleep)
    task = hass.async_create_background_task(REAL_HEARTBEAT_LOOP(rt), "test heartbeat loop")
    for _ in range(200):
        await no_sleep(0)
        if relay.heartbeats:
            break
    rt.care_ended = True
    task.cancel()
    assert relay.heartbeats and rt.connected


async def test_unchanged_snapshot_keepalive(hass, loaded_entry, relay, freezer):
    """A quiet, healthy house still sends a snapshot every 20 min (Manager flags > 45 min as stale)."""
    rt = loaded_entry.runtime_data
    await rt.async_evaluate()
    assert len(relay.snapshots) == 1
    freezer.tick(15 * MIN)
    await rt.async_evaluate()
    assert len(relay.snapshots) == 1  # unchanged, < 20 min
    freezer.tick(6 * MIN)
    await rt.async_evaluate()
    assert len(relay.snapshots) == 2  # unchanged, but keepalive due
