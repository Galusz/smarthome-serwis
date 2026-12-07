"""Config entries in an error state."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant

from ..const import DOMAIN
from ..redact import redact
from .tracker import SinceTracker

ERROR_STATES = {
    ConfigEntryState.SETUP_ERROR: "setup_error",
    ConfigEntryState.SETUP_RETRY: "setup_retry",
    ConfigEntryState.MIGRATION_ERROR: "migration_error",
    ConfigEntryState.FAILED_UNLOAD: "failed_unload",
}


def collect_entries(hass: HomeAssistant, tracker: SinceTracker, now_ms: int) -> list[dict]:
    out = []
    active: set[str] = set()
    for entry in hass.config_entries.async_entries():
        if entry.domain == DOMAIN or entry.disabled_by is not None:
            continue
        st = ERROR_STATES.get(entry.state)
        if st is None:
            continue
        key = f"entry:{entry.entry_id}:{st}"
        active.add(key)
        since = tracker.observe(key, True, now_ms)
        out.append({"d": entry.domain, "st": st, "since": since, "_title": redact(entry.title or "", 60), "_eid": entry.entry_id})
    tracker.retain("entry:", active)
    out.sort(key=lambda x: (x["d"], x["_eid"]))
    return out
