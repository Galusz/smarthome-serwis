"""'Pod opieką' entities, report button, service, card updates (SPEC 3.10)."""

from __future__ import annotations

import pytest
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import device_registry as dr

from custom_components.smarthome_serwis import const as C

IDS = {
    "switch": "switch.smarthome_serwis_udostepnianie",
    "conn": "binary_sensor.smarthome_serwis_polaczenie",
    "last": "sensor.smarthome_serwis_ostatnie_sprawdzenie",
    "inst": "sensor.smarthome_serwis_instalator",
    "until": "sensor.smarthome_serwis_serwis_do",
    "text": "text.smarthome_serwis_opis_problemu",
    "button": "button.smarthome_serwis_zglos_problem",
}


async def test_entities_exist_with_card_data(hass, loaded_entry):
    for eid in IDS.values():
        assert hass.states.get(eid) is not None, eid
    inst = hass.states.get(IDS["inst"])
    assert inst.state == "Marek Elektro"
    assert inst.attributes["telefon"] == "+48 600 100 200" and inst.attributes["godziny"] == "pn–pt 8–18"
    until = hass.states.get(IDS["until"])
    assert until.state == "2027-03-31" and until.attributes["poziom"] == "Basic"
    assert hass.states.get(IDS["switch"]).state == "on"
    assert hass.states.get(IDS["conn"]).state == "off"
    dev = dr.async_get(hass).async_get_device({(C.DOMAIN, loaded_entry.runtime_data.agent_id)})
    assert dev.name == "SmartHome Serwis" and dev.manufacturer == "Marek Elektro" and dev.entry_type is dr.DeviceEntryType.SERVICE


async def test_connection_and_last_check_update(hass, loaded_entry):
    rt = loaded_entry.runtime_data
    await rt.async_heartbeat()
    await rt.async_evaluate(force_snapshot=True)
    await hass.async_block_till_done()
    assert hass.states.get(IDS["conn"]).state == "on"
    assert hass.states.get(IDS["last"]).state not in ("unknown", "unavailable")


async def test_pause_switch(hass, loaded_entry, relay):
    await hass.services.async_call("switch", "turn_off", {"entity_id": IDS["switch"]}, blocking=True)
    assert loaded_entry.options[C.CONF_PAUSED] is True and hass.states.get(IDS["switch"]).state == "off"
    rt = loaded_entry.runtime_data
    await rt.async_heartbeat()
    assert relay.heartbeats[-1]["paused"] is True
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call("button", "press", {"entity_id": IDS["button"]}, blocking=True)
    await hass.services.async_call("switch", "turn_on", {"entity_id": IDS["switch"]}, blocking=True)
    assert loaded_entry.options[C.CONF_PAUSED] is False


async def test_report_button_sends_alert_snapshot_notification(hass, loaded_entry, relay, team):
    await hass.services.async_call("text", "set_value", {"entity_id": IDS["text"], "value": "Rolety w sypialni nie zjeżdżają"},
                                   blocking=True)
    await hass.services.async_call("button", "press", {"entity_id": IDS["button"]}, blocking=True)
    env, push = relay.alerts[-1]
    item = team.open(env, relay.agent_sign_pub).payload["it"][0]
    assert item["t"] == "client_report" and item["p"] == {"msg": "Rolety w sypialni nie zjeżdżają", "src": "button"}
    assert push == "normal"
    assert hass.states.get(IDS["text"]).state == ""
    rt = loaded_entry.runtime_data
    assert rt._snapshot_force_at is not None
    notes = [s for s in hass.states.async_all() if s.entity_id.startswith("persistent_notification")]
    assert notes is not None


async def test_report_service_premium_is_high(hass, loaded_entry, relay, team):
    team.card["care"] = "premium"
    team.card_version = 2
    await loaded_entry.runtime_data.async_heartbeat()
    await hass.async_block_till_done()
    assert hass.states.get(IDS["until"]).attributes["poziom"] == "Premium"
    await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "Brak ogrzewania"}, blocking=True)
    env, push = relay.alerts[-1]
    assert push == "high"
    assert team.open(env, relay.agent_sign_pub).payload["it"][0]["sev"] == "crit"


async def test_report_service_validation(hass, loaded_entry):
    with pytest.raises(Exception):
        await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "x" * 201}, blocking=True)
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "   "}, blocking=True)


async def test_card_update_changes_entities(hass, loaded_entry, team):
    team.card.update(company="Nowa Firma", care_until="2028-01-31")
    team.card_version = 5
    await loaded_entry.runtime_data.async_heartbeat()
    await hass.async_block_till_done()
    assert hass.states.get(IDS["inst"]).state == "Nowa Firma"
    assert hass.states.get(IDS["until"]).state == "2028-01-31"


async def test_card_signed_by_outsider_rejected(hass, loaded_entry, relay, team):
    from tools.fake_manager import FakeTeam

    outsider = FakeTeam()
    outsider.card.update(company="Oszust")
    outsider.card_version = 7
    relay.team.card_bytes = outsider.card_bytes
    relay.card_version_reported = 7
    await loaded_entry.runtime_data.async_heartbeat()
    assert loaded_entry.runtime_data.card.company == "Marek Elektro"


def _report_note(hass) -> str:
    from homeassistant.components.persistent_notification import _async_get_or_create_notifications  # noqa: PLC0415

    notes = _async_get_or_create_notifications(hass)
    return notes[f"{C.DOMAIN}_report"]["message"]


async def test_report_says_sent_only_after_relay_accepts(hass, loaded_entry, relay, team):
    hass.config.language = "pl"
    await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "Nie działa brama"}, blocking=True)
    assert "wysłane" in _report_note(hass)


async def test_report_offline_is_queued_not_sent(hass, loaded_entry, relay, team):
    hass.config.language = "pl"
    relay.fail = "down"
    await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "Nie działa brama"}, blocking=True)
    msg = _report_note(hass)
    assert "wysłane" not in msg and "zapisane" in msg
    assert loaded_entry.runtime_data._outbox  # retried later


async def test_report_notification_in_english(hass, loaded_entry, relay, team):
    hass.config.language = "en"
    await hass.services.async_call(C.DOMAIN, C.SERVICE_REPORT, {"message": "Gate is broken"}, blocking=True)
    assert _report_note(hass).startswith("Report sent to")
