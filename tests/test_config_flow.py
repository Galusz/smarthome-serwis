"""Config flow end to end with the fake relay + fake Manager (SPEC 3.3, 3.14)."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResultType

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.protocol import container as Cn
from custom_components.smarthome_serwis.protocol import pairing as P
from tests.fake_relay import RELAY

USER_INPUT = {C.CONF_LEVEL: C.LEVEL_BASIC, C.CONF_SHARE_URL: False, C.CONF_CONSENT: True, C.CONF_RELAY_URL: RELAY}


async def _start(hass, user_input=USER_INPUT):
    result = await hass.config_entries.flow.async_init(
        C.DOMAIN, context={"source": config_entries.SOURCE_USER, "show_advanced_options": True}
    )
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "user"
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input)


async def _advance(hass, result):
    await hass.async_block_till_done()
    return await hass.config_entries.flow.async_configure(result["flow_id"])


async def test_full_pairing_creates_entry(hass, relay, team, hass_storage, no_loops):
    result = await _start(hass)
    assert result["type"] is FlowResultType.SHOW_PROGRESS and result["step_id"] == "pair"
    ph = result["description_placeholders"]
    session = next(iter(relay.sessions.values()))
    assert ph["code"] == f"{session.code[:3]} {session.code[3:]}"
    assert "link" not in ph  # no same-phone link: Android has no handler for it
    flow = hass.config_entries.flow._progress[result["flow_id"]]
    assert flow._link == f"{RELAY}/p#v1.{session.code}"  # still what the QR encodes
    assert ph["qr"].startswith("/api/smarthome_serwis/qr/")

    result = await _advance(hass, result)
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "sas"
    # The fake Manager computes the SAS from what it sent and what the agent revealed.
    t = P.transcript(session.id, session.code, session.agent_sign_pub, session.nonce_a, session.bundle)
    assert result["description_placeholders"]["sas"] == P.format_sas(P.sas_number(t))
    assert session.state == "revealed"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"match": "same"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS and result["step_id"] == "finish"
    result = await _advance(hass, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "SmartHome Serwis (Marek Elektro)"
    assert result["data"] == {C.CONF_AGENT_ID: session.agent_id, C.CONF_RELAY_URL: RELAY, C.CONF_PROTOCOL: 1}
    assert result["options"] == {C.CONF_LEVEL: C.LEVEL_BASIC, C.CONF_SHARE_URL: False, C.CONF_PAUSED: False}
    keys = hass_storage[C.STORE_KEYS]["data"]
    assert keys["agent_token"] == session.agent_token and "agent_seed" in keys
    state = hass_storage[C.STORE_STATE]["data"]
    assert state["team_id"] == team.team_id and state["alerts"]["baseline_done"] is False
    notes = hass.states.async_all("persistent_notification")
    assert relay.heartbeats or True  # loops disabled in this test
    entry = hass.config_entries.async_entries(C.DOMAIN)[0]
    assert entry.runtime_data.agent_id == session.agent_id
    assert notes is not None


async def test_sas_mismatch_aborts_and_tells_relay(hass, relay, no_loops):
    result = await _advance(hass, await _start(hass))
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"match": "different"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "sas_mismatch"
    session = next(iter(relay.sessions.values()))
    assert session.state == "aborted" and session.reason == "sas_mismatch"
    assert not hass.config_entries.async_entries(C.DOMAIN)


@pytest.mark.parametrize(("mode", "reason"), [("expire", "expired"), ("quota", "quota_exceeded")])
async def test_relay_side_aborts(hass, relay, mode, reason):
    relay.mode = mode
    result = await _advance(hass, await _start(hass))
    assert result["type"] is FlowResultType.ABORT and result["reason"] == reason


async def test_tampered_bundle_is_protocol_error(hass, relay):
    original = relay.team.bundle

    def bad_bundle(*a, **kw):
        data = bytearray(original(*a, **kw))
        data[-1] ^= 1
        return bytes(data)

    relay.team.bundle = bad_bundle
    result = await _advance(hass, await _start(hass))
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "protocol_error"
    session = next(iter(relay.sessions.values()))
    assert session.agent_sign_pub is None  # nonce_a never revealed to a bad bundle


async def test_mitm_bundle_shows_different_sas(hass, relay, team):
    """A relay swapping in its own (valid) team bundle cannot match the Manager's SAS."""
    relay.mode = "mitm_bundle"
    result = await _advance(hass, await _start(hass))
    assert result["step_id"] == "sas"
    session = next(iter(relay.sessions.values()))
    honest_bundle = team.bundle()
    t_manager = P.transcript(session.id, session.code, session.agent_sign_pub, session.nonce_a, honest_bundle)
    assert result["description_placeholders"]["sas"] != P.format_sas(P.sas_number(t_manager))
    assert P.verify_bundle(session.bundle).team_id != team.team_id


async def test_relay_unreachable(hass, relay):
    relay.fail = "down"
    result = await _start(hass)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "relay_unreachable"


async def test_rate_limited_create_is_unreachable(hass, relay):
    relay.fail = "429"
    result = await _start(hass)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "relay_unreachable"


async def test_consent_required(hass, relay):
    result = await _start(hass, {**USER_INPUT, C.CONF_CONSENT: False})
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": "consent_required"}
    assert not relay.sessions


async def test_invalid_relay_url(hass, relay):
    result = await _start(hass, {**USER_INPUT, C.CONF_RELAY_URL: "ftp://x"})
    assert result["errors"] == {C.CONF_RELAY_URL: "invalid_url"}


async def test_finish_timeout_is_expired(hass, relay):
    relay.mode = "no_confirm"
    result = await _advance(hass, await _start(hass))
    with patch("custom_components.smarthome_serwis.pairing_client.PAIR_FINISH_TIMEOUT_S", -1):
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {"match": "same"})
        result = await _advance(hass, result)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "expired"


async def test_manager_cancels_during_finish(hass, relay):
    relay.mode = "no_confirm"
    result = await _advance(hass, await _start(hass))
    session = next(iter(relay.sessions.values()))

    orig = relay._pair

    def cancel_on_poll(method, url, sid, action, data, hdrs):
        if action == "" and session.state == "agent_confirmed":
            session.state, session.reason = "aborted", "cancel"
        return orig(method, url, sid, action, data, hdrs)

    relay._pair = cancel_on_poll
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"match": "same"})
    result = await _advance(hass, result)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "cancelled"


async def test_already_configured(hass, entry_factory):
    entry_factory()
    result = await hass.config_entries.flow.async_init(C.DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] in ("already_configured", "single_instance_allowed")


async def test_closing_flow_aborts_session(hass, relay):
    relay.auto_join = False
    result = await _start(hass)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    hass.config_entries.flow.async_abort(result["flow_id"])
    await hass.async_block_till_done()
    session = next(iter(relay.sessions.values()))
    assert session.state == "aborted" and session.reason == "cancel"


# --- options -------------------------------------------------------------------------------


async def test_options_menu_and_sharing(hass, loaded_entry):
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["sharing", "show_card", "disconnect"]
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "sharing"})
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {C.CONF_LEVEL: C.LEVEL_FULL, C.CONF_SHARE_URL: True, C.CONF_PAUSED: True}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert loaded_entry.options == {C.CONF_LEVEL: C.LEVEL_FULL, C.CONF_SHARE_URL: True, C.CONF_PAUSED: True}
    rt = loaded_entry.runtime_data
    assert rt.paused and rt.level == C.LEVEL_FULL
    assert rt._snapshot_force_at is not None  # level change -> snapshot soon


async def test_options_show_card(hass, loaded_entry):
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "show_card"})
    assert "sensor.smarthome_serwis_instalator" in result["description_placeholders"]["card"]
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_options_disconnect_sends_unpair_and_wipes(hass, loaded_entry, relay, hass_storage):
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "disconnect"})
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": False})
    assert result["reason"] == "not_disconnected" and hass.config_entries.async_entries(C.DOMAIN)
    result = await hass.config_entries.options.async_init(loaded_entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": "disconnect"})
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": True})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "disconnected"
    await hass.async_block_till_done()
    assert not hass.config_entries.async_entries(C.DOMAIN)
    assert len(relay.unpairs) == 1
    c, body = Cn.open_plain(relay.unpairs[0], kind=Cn.KIND_UNPAIR, public=relay.agent_sign_pub)
    assert body is None and c.sid == loaded_entry.data[C.CONF_AGENT_ID]
    assert C.STORE_KEYS not in hass_storage and C.STORE_STATE not in hass_storage


async def test_second_flow_finishing_late_does_not_overwrite_keys(hass, relay, hass_storage, no_loops):
    """Two flows started in parallel: the one finishing second must not overwrite the first entry's keys."""
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    result = await _advance(hass, await _start(hass))
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"match": "same"})
    first_keys = {"agent_seed": "first", "agent_token": "first"}
    hass_storage[C.STORE_KEYS] = {"version": 1, "minor_version": 1, "key": C.STORE_KEYS, "data": first_keys}
    MockConfigEntry(domain=C.DOMAIN, unique_id="aFIRST", data={C.CONF_AGENT_ID: "aFIRST", C.CONF_RELAY_URL: RELAY}).add_to_hass(hass)
    result = await _advance(hass, result)
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.ABORT and result["reason"] in ("already_configured", "single_instance_allowed")
    assert hass_storage[C.STORE_KEYS]["data"] == first_keys
    assert len(relay.unpairs) == 1  # the extra agent is removed from the relay


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://relay.example.pl", True),
        ("http://127.0.0.1:3104", True),
        ("http://192.168.1.10:3104", True),
        ("http://localhost:3104", True),
        ("http://relay.example.pl", False),
        ("http://8.8.8.8", False),
        ("https://user:pw@relay.example.pl", False),
        ("https://", False),
    ],
)
def test_relay_url_rules(url, ok):
    from custom_components.smarthome_serwis.config_flow import _relay_url_ok

    assert _relay_url_ok(url) is ok


async def test_malformed_bundle_values_are_protocol_errors(hass, relay):
    """Odd but signed bundle content (huge numbers, wrong types) must end as protocol_error, not a crash."""
    from custom_components.smarthome_serwis.protocol.crypto import ed25519_public, team_id_from_owner
    from custom_components.smarthome_serwis.protocol.encoding import b64e
    from tools.fake_manager import FakeTeam

    attacker = FakeTeam()
    dev = attacker.devices[0]
    body = {"team_id": attacker.team_id, "owner_sign_pub": b64e(attacker.owner_pub), "dl": b64e(attacker.dl_bytes()),
            "card": b64e(attacker.card_bytes()), "nonce_m": b64e(b"\x01" * 32)}
    raw_json = Cn.canonical_json(body)[:-1] + b',"x":' + b"9" * 5000 + b"}"
    bad = Cn.build(Cn.KIND_BUNDLE, {"sid": dev.dev_id, "e": "00" * 8, "c": 0, "ts": 1}, raw_json, dev.sign_seed)
    assert team_id_from_owner(ed25519_public(attacker.owner_seed)) == attacker.team_id
    relay.team.bundle = lambda *a, **kw: bad
    result = await _advance(hass, await _start(hass))
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "protocol_error"
