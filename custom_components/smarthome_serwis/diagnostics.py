"""Diagnostics = the answer to "what does the installer see" (SPEC 3.13)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from .const import CONF_LEVEL, CONF_PAUSED, CONF_RELAY_URL, CONF_SHARE_URL
from .protocol.crypto import short_fingerprint

# "url": the shared remote access URL (Nabu Casa / DDNS); "msg": the client's own report text.
# Diagnostics often end up pasted into public issues.
TO_REDACT = {"agent_token", "agent_id", "team_id", "agent_sign", "agent_seed", "owner_sign_pub", "sid", "url", "msg"}


def _iso(ms: int | None) -> str | None:
    return dt_util.utc_from_timestamp(ms / 1000).isoformat() if ms else None


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry) -> dict[str, Any]:
    rt = entry.runtime_data
    data = {
        "entry": {
            "agent_id": rt.agent_id,
            "relay_url": entry.data[CONF_RELAY_URL],
            "options": {
                "level": entry.options.get(CONF_LEVEL),
                "share_access_url": entry.options.get(CONF_SHARE_URL),
                "paused": entry.options.get(CONF_PAUSED, False),
            },
        },
        "pinned": {
            "team_id": rt.team_id,
            "owner_sign_pub_fp": short_fingerprint(rt.owner_sign_pub),
            "device_list_version": rt.dl.version,
            "devices": len(rt.dl.devices),
            "card_version": rt.card.version if rt.card else 0,
        },
        "transport": {
            "last_heartbeat": _iso(rt.connected_at),
            "last_snapshot": _iso(rt.last_snapshot_at),
            "last_error": rt.last_error,
            "fail_count_24h": rt.fail_count_24h,
            "care_ended": rt.care_ended,
        },
        "agent": {"started": _iso(rt.started_ms), "grace_until": _iso(rt.grace_until), "skew_s": rt.skew_s},
        "last_sent_snapshot": rt.last_sent_snapshot,
        "last_alerts": list(rt.engine.state.get("history", [])),
        "open_alerts": rt.engine.open_keys,
        "baseline": rt.engine.baseline_keys,
        "sources": rt.last_collected.src if rt.last_collected else {},
    }
    return async_redact_data(data, TO_REDACT)
