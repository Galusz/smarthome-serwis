"""cert_expiry entities only."""

from __future__ import annotations

from datetime import datetime

from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant

from ..adapters.registry import entities_by_platform
from ..redact import redact


def collect_certs(hass: HomeAssistant, now_ms: int) -> list[dict]:
    out = []
    for ent in entities_by_platform(hass, "cert_expiry", domain="sensor"):
        if ent.disabled_by is not None:
            continue
        state = hass.states.get(ent.entity_id)
        if state is None or state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
            continue
        try:
            exp = datetime.fromisoformat(state.state).timestamp() * 1000
        except ValueError:
            continue
        item = {"days": int((exp - now_ms) // 86_400_000)}
        entry = hass.config_entries.async_get_entry(ent.config_entry_id) if ent.config_entry_id else None
        if entry is not None and entry.data.get("host"):
            item["_host"] = redact(str(entry.data["host"]), 60)
        out.append(item)
    out.sort(key=lambda x: x["days"])
    return out
