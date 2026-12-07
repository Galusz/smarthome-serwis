"""Diagnostics: no tokens or keys, the last snapshot in plain form (SPEC 3.13)."""

from __future__ import annotations

import json

from custom_components.smarthome_serwis.diagnostics import async_get_config_entry_diagnostics
from custom_components.smarthome_serwis.protocol.encoding import b64e


async def test_diagnostics_redacted(hass, loaded_entry, hass_storage, relay, team):
    rt = loaded_entry.runtime_data
    await rt.async_heartbeat()
    await rt.async_evaluate(force_snapshot=True)
    await rt.async_flush_alerts(force=True)
    diag = await async_get_config_entry_diagnostics(hass, loaded_entry)
    dumped = json.dumps(diag, default=str)
    keys = hass_storage["smarthome_serwis.keys"]["data"]
    for secret in (keys["agent_token"], keys["agent_seed"], rt.agent_id, rt.team_id, b64e(rt.owner_sign_pub)):
        assert secret not in dumped
    assert diag["entry"]["agent_id"] == "**REDACTED**" and diag["pinned"]["team_id"] == "**REDACTED**"
    assert diag["pinned"]["owner_sign_pub_fp"].count("-") == 1
    assert diag["last_sent_snapshot"]["v"] == 1 and diag["last_sent_snapshot"]["lvl"] == "basic"
    assert diag["last_alerts"] and diag["sources"]["logs"] == "ok"
    assert diag["transport"]["last_heartbeat"] and diag["transport"]["fail_count_24h"] == 0
