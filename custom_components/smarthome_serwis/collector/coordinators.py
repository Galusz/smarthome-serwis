"""ZHA, Z-Wave JS and Zigbee2MQTT coordinator health (SPEC 3.4)."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import STATE_OFF, STATE_ON, STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er

from ..const import COORDINATOR_UNAVAILABLE_MIN_DEVICES, COORDINATOR_UNAVAILABLE_SHARE, SRC_OK, SRC_UNAVAILABLE
from .tracker import SinceTracker

_BAD = {ConfigEntryState.SETUP_ERROR, ConfigEntryState.SETUP_RETRY, ConfigEntryState.MIGRATION_ERROR}


def _entry_status(hass: HomeAssistant, domain: str) -> str | None:
    entries = [e for e in hass.config_entries.async_entries(domain) if e.disabled_by is None]
    if not entries:
        return None
    if any(e.state in _BAD for e in entries):
        return "lost"
    if all(e.state is ConfigEntryState.LOADED for e in entries):
        return "ok"
    return "unknown"


def z2m_bridge_entities(hass: HomeAssistant) -> list[er.RegistryEntry]:
    """Bridge connection-state entities created by Zigbee2MQTT discovery (platform mqtt)."""
    return [
        e
        for e in er.async_get(hass).entities.values()
        if e.platform == "mqtt" and e.disabled_by is None and "bridge" in (e.unique_id or "")
        and "connection_state" in (e.unique_id or "")
    ]


def collect_coordinators(
    hass: HomeAssistant, tracker: SinceTracker, now_ms: int, dev_section: dict
) -> tuple[list[dict], dict[str, str]]:
    total = dev_section["by"]
    unavailable_by: dict[str, int] = {}
    for item in dev_section["un"]:
        unavailable_by[item["d"]] = unavailable_by.get(item["d"], 0) + 1

    out, src = [], {}
    for domain in ("zha", "zwave_js"):
        st = _entry_status(hass, domain)
        if st is None:
            if domain == "zwave_js":
                src["zwave"] = SRC_UNAVAILABLE
            # Integration removed: forget its state keys, or an old "lost" start time would make a
            # re-added coordinator look lost for hours at once.
            tracker.retain(f"coord:{domain}:", set())
            continue
        if domain == "zwave_js":
            src["zwave"] = SRC_OK
        n_total, n_un = total.get(domain, 0), unavailable_by.get(domain, 0)
        if st == "ok" and n_total >= COORDINATOR_UNAVAILABLE_MIN_DEVICES and n_un > COORDINATOR_UNAVAILABLE_SHARE * n_total:
            st = "lost"  # auxiliary signal: > 80 % of the integration's devices are unavailable
        since = tracker.observe(f"coord:{domain}:{st}", True, now_ms)
        for other in ("ok", "lost", "unknown"):
            if other != st:
                tracker.observe(f"coord:{domain}:{other}", False, now_ms)
        out.append({"d": domain, "st": st, "since": since})

    bridges = z2m_bridge_entities(hass)
    if not bridges:
        src["z2m"] = SRC_UNAVAILABLE
        tracker.retain("coord:mqtt:", set())
    else:
        src["z2m"] = SRC_OK
        states = [hass.states.get(e.entity_id) for e in bridges]
        if any(s is not None and s.state == STATE_ON for s in states):
            st = "ok"
        elif any(s is not None and s.state in (STATE_OFF, STATE_UNAVAILABLE) for s in states):
            st = "lost"
        else:
            st = "unknown"
        since = tracker.observe(f"coord:mqtt:{st}", True, now_ms)
        for other in ("ok", "lost", "unknown"):
            if other != st:
                tracker.observe(f"coord:mqtt:{other}", False, now_ms)
        out.append({"d": "mqtt", "st": st, "since": since})
    return out, src
