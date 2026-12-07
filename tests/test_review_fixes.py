"""Regression tests for the second review round (reload vs restart, store races, trimming, flows, collectors)."""

from __future__ import annotations

import logging
from datetime import timedelta
from unittest.mock import patch

from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.util import dt as dt_util

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis import runtime as R
from custom_components.smarthome_serwis.collector.coordinators import collect_coordinators
from custom_components.smarthome_serwis.collector.devices import collect_devices, short_id
from custom_components.smarthome_serwis.collector.tracker import SinceTracker
from custom_components.smarthome_serwis.diagnostics import async_get_config_entry_diagnostics
from tests.fake_relay import RELAY
from tests.helpers import add_device, add_entity, add_entry

USER_INPUT = {C.CONF_LEVEL: C.LEVEL_BASIC, C.CONF_SHARE_URL: False, C.CONF_CONSENT: True, C.CONF_RELAY_URL: RELAY}


def _now_ms() -> int:
    return int(dt_util.utcnow().timestamp() * 1000)


# -- #1 setup on a running HA (reload, pairing) is not an HA restart ---------------------------------
async def test_setup_on_running_ha_is_not_a_restart(hass, entry_factory, relay, no_loops):
    entry = entry_factory()
    assert await hass.config_entries.async_setup(entry.entry_id)  # hass fixture is already running
    await hass.async_block_till_done()
    rt = entry.runtime_data
    assert rt.state["mon"].get("restarts", 0) == 0
    assert rt.ha_started_ms is None
    await rt.async_evaluate()
    await rt.async_flush_alerts(force=True)
    assert relay.alerts == []  # no false ha_restarted


async def test_reload_keeps_real_ha_start(hass, loaded_entry, no_loops):
    rt = loaded_entry.runtime_data
    started = rt.ha_started_ms
    assert started is not None and rt.state["mon"]["restarts"] == 1
    assert await hass.config_entries.async_reload(loaded_entry.entry_id)
    await hass.async_block_till_done()
    rt2 = loaded_entry.runtime_data
    assert rt2 is not rt and rt2.ha_started_ms == started and rt2.state["mon"]["restarts"] == 1
    assert rt2._ha_booting is False


# -- #3 unload writes state at once; removal is final -----------------------------------------------
async def test_unload_saves_state_and_remove_leaves_no_file(hass, loaded_entry, hass_storage, freezer):
    rt = loaded_entry.runtime_data
    rt.state["marker"] = 1
    assert await hass.config_entries.async_unload(loaded_entry.entry_id)
    assert hass_storage[C.STORE_STATE]["data"]["marker"] == 1
    rt.stores.schedule_state_save(0)  # a late call from a loop finishing after unload
    await hass.config_entries.async_remove(loaded_entry.entry_id)
    await hass.async_block_till_done()
    freezer.tick(timedelta(minutes=10))
    await hass.async_block_till_done()
    assert C.STORE_STATE not in hass_storage and C.STORE_KEYS not in hass_storage


# -- #11 first failure survives restarts --------------------------------------------------------------
async def test_first_failure_persists_across_reload(hass, loaded_entry, relay, freezer):
    rt = loaded_entry.runtime_data
    relay.fail = "down"
    await rt.async_heartbeat()
    first = rt.first_failure_at
    assert first is not None and rt.state["first_failure_at"] == first
    assert await hass.config_entries.async_reload(loaded_entry.entry_id)
    await hass.async_block_till_done()
    rt = loaded_entry.runtime_data
    assert rt.first_failure_at == first
    freezer.tick(timedelta(hours=25))
    await rt.async_heartbeat()
    assert ir.async_get(hass).async_get_issue(C.DOMAIN, C.ISSUE_RELAY_UNREACHABLE) is not None
    relay.fail = None
    await rt.async_heartbeat()
    assert rt.first_failure_at is None and "first_failure_at" not in rt.state


# -- #9 actions unavailable after care ended ---------------------------------------------------------
async def test_actions_unavailable_after_care_ended(hass, loaded_entry, relay):
    rt = loaded_entry.runtime_data
    relay.fail = "gone"
    await rt.async_heartbeat()
    await hass.async_block_till_done()
    for eid in ("button.smarthome_serwis_zglos_problem", "switch.smarthome_serwis_udostepnianie",
                "text.smarthome_serwis_opis_problemu"):
        assert hass.states.get(eid).state == "unavailable", eid
    assert hass.states.get("sensor.smarthome_serwis_instalator").state == "Marek Elektro"


# -- #10 diagnostics redact the access URL and the client's report text --------------------------------
async def test_diagnostics_redact_url_and_report_text(hass, loaded_entry, relay):
    rt = loaded_entry.runtime_data
    rt.last_sent_snapshot = {"v": 1, "url": "https://abc.ui.nabu.casa"}
    rt.engine.state["history"].append({"at": 1, "it": [{"t": "client_report", "msg": "Klucz pod wycieraczką"}]})
    diag = await async_get_config_entry_diagnostics(hass, loaded_entry)
    dumped = repr(diag)
    assert "nabu.casa" not in dumped and "wycieraczk" not in dumped


# -- #14 oversize snapshot: progressive trimming, one warning ------------------------------------------
async def test_oversize_snapshot_is_trimmed_and_warned_once(hass, loaded_entry, relay, caplog, monkeypatch):
    rt = loaded_entry.runtime_data
    monkeypatch.setattr(R, "MAX_DECOMPRESSED", 4000)
    big = [{"id": f"{i:012x}", "d": "zha", "mf": "LUMI", "mo": "lumi.sensor_wleak.aq1", "since": i} for i in range(300)]

    def payload():
        return {"v": 1, "dev": {"n": 300, "by": {"zha": 300}, "un": list(big), "inv": list(big)}, "bat": list(big),
                "log": {"zha": {"e1h": 1, "tpl": ["x" * 100] * 5}}}

    with caplog.at_level(logging.WARNING):
        assert await rt._send_snapshot(payload(), inventory=True, t=_now_ms())
        assert await rt._send_snapshot(payload(), inventory=True, t=_now_ms())
    sent = relay.open_last_snapshot()
    assert "inv" not in sent["dev"] and len(sent["dev"]["un"]) <= 10 and len(sent["bat"]) <= 10
    assert rt.last_full_at is not None  # no inventory retry every 5 minutes
    assert sum("Snapshot too large" in r.message for r in caplog.records) == 1


# -- #12 unexpected pairing errors end the flow with protocol_error ------------------------------------
async def _start(hass):
    result = await hass.config_entries.flow.async_init(
        C.DOMAIN, context={"source": config_entries.SOURCE_USER, "show_advanced_options": True})
    return await hass.config_entries.flow.async_configure(result["flow_id"], USER_INPUT)


async def test_pairing_non_json_poll_answer_aborts(hass, relay):
    async def html(*_a, **_kw):
        return b"<html>proxy</html>"

    with patch("custom_components.smarthome_serwis.transport.RelayClient.get_pair_session", html):
        result = await _start(hass)
        await hass.async_block_till_done()
        result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "protocol_error"


async def test_pairing_unexpected_exception_aborts(hass, relay):
    async def boom(self):
        raise RuntimeError("bug")

    with patch("custom_components.smarthome_serwis.pairing_client.AgentPairing.wait_for_bundle", boom):
        result = await _start(hass)
        await hass.async_block_till_done()
        result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "protocol_error"


async def test_pairing_start_unexpected_exception_aborts(hass, relay):
    async def boom(self):
        raise RuntimeError("bug")

    with patch("custom_components.smarthome_serwis.pairing_client.AgentPairing.start", boom):
        result = await _start(hass)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "protocol_error"


# -- #8 disconnect reports the real unpair result ------------------------------------------------------
async def test_disconnect_offline_says_so(hass, loaded_entry, relay):
    relay.fail = "down"
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "disconnect"})
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": True})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "disconnected_offline"
    assert not hass.config_entries.async_entries(C.DOMAIN)  # removal finished before the answer


# -- #15 company rename updates device manufacturer and the default title -----------------------------
async def test_company_rename_updates_device_and_title(hass, loaded_entry, relay, team):
    rt = loaded_entry.runtime_data
    team.card["company"] = "Nowa Firma"
    team.card_version = 2
    await rt.async_heartbeat()
    await hass.async_block_till_done()
    dev = dr.async_get(hass).async_get_device({(C.DOMAIN, rt.agent_id)})
    assert dev.manufacturer == "Nowa Firma"
    assert loaded_entry.title == "SmartHome Serwis (Nowa Firma)"


async def test_company_rename_keeps_user_title(hass, loaded_entry, relay, team):
    hass.config_entries.async_update_entry(loaded_entry, title="Mój serwis")
    rt = loaded_entry.runtime_data
    team.card["company"] = "Nowa Firma"
    team.card_version = 2
    await rt.async_heartbeat()
    assert loaded_entry.title == "Mój serwis"


# -- #6 English texts ----------------------------------------------------------------------------------
async def test_dashboard_card_title_follows_language(hass, loaded_entry):
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "show_card"})
    assert "title: Under care" in result["description_placeholders"]["card"]
    hass.config.language = "pl"
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "show_card"})
    assert "title: Pod opieką" in result["description_placeholders"]["card"]


# -- #17 / #19 collectors --------------------------------------------------------------------------------
async def test_removed_coordinator_forgets_its_since(hass):
    tracker = SinceTracker({"coord:zha:lost": 1, "coord:zha:ok": 2, "coord:mqtt:lost": 3, "other": 4})
    collect_coordinators(hass, tracker, _now_ms(), {"by": {}, "un": []})  # no zha, no z2m bridge
    assert tracker.data == {"other": 4}


async def test_battery_odd_values_and_weakest_sensor(hass):
    zha = add_entry(hass, "zha")
    d = add_device(hass, zha, "two_batt")
    attrs = {"device_class": "battery", "unit_of_measurement": "%"}
    add_entity(hass, zha, "sensor", "b1", "inf", attrs, device=d)
    add_entity(hass, zha, "sensor", "b2", "nan", attrs, device=d)
    add_entity(hass, zha, "sensor", "b3", "5", attrs, device=d)
    add_entity(hass, zha, "sensor", "b4", "80", attrs, device=d)
    _, bats, _ = collect_devices(hass, _now_ms())
    assert [(b["id"], b["pct"]) for b in bats] == [(short_id(d.id), 5)]
    zha.mock_state(hass, ConfigEntryState.NOT_LOADED)
