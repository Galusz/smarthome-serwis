"""Backups: entities of the backup integration + Supervisor list (SPEC 3.4)."""

from __future__ import annotations

from datetime import datetime

from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant

from ..adapters import supervisor
from ..adapters.registry import entities_by_platform
from ..const import SRC_DISABLED, SRC_ERROR, SRC_OK, SRC_UNAVAILABLE

KEYS = ("last_successful_automatic_backup", "last_attempted_automatic_backup", "next_scheduled_automatic_backup")
DAY_MS = 86_400_000
LOCAL_LOCATIONS = {None, "", ".local", "local", "backup.local", "hassio.local"}


def _ts(hass: HomeAssistant, entity_id: str) -> int | None:
    state = hass.states.get(entity_id)
    if state is None or state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN, ""):
        return None
    try:
        return int(datetime.fromisoformat(state.state).timestamp() * 1000)
    except ValueError:
        return None


def entity_values(hass: HomeAssistant) -> tuple[str, dict[str, int | None]]:
    values: dict[str, int | None] = {}
    found = disabled = 0
    for key in KEYS:
        entries = entities_by_platform(hass, "backup", translation_key=key, domain="sensor")
        if not entries:
            continue
        found += 1
        enabled = [e for e in entries if e.disabled_by is None]
        if not enabled:
            disabled += 1
            continue
        values[key] = _ts(hass, enabled[0].entity_id)
    if found == 0:
        return SRC_UNAVAILABLE, {}
    if disabled == found:
        return SRC_DISABLED, {}
    return SRC_OK, values


async def collect_backup(hass: HomeAssistant, memory: dict, now_ms: int) -> tuple[dict | None, str]:
    """``memory`` (persisted) keeps fail streak and success history between runs."""
    status, values = entity_values(hass)
    sup_list = None
    sup_status = SRC_UNAVAILABLE
    if supervisor.is_supervised(hass):
        try:
            sup_list = await supervisor.backups(hass)
            sup_status = SRC_OK
        except Exception:  # noqa: BLE001 - adapter boundary, logged by caller at DEBUG
            sup_status = SRC_ERROR
    if status != SRC_OK and sup_list is None:
        return None, status if status != SRC_UNAVAILABLE else sup_status

    last_ok = values.get("last_successful_automatic_backup")
    last_try = values.get("last_attempted_automatic_backup")
    nxt = values.get("next_scheduled_automatic_backup")
    source = "entities" if status == SRC_OK else "supervisor"

    hist: list[int] = [t for t in memory.get("ok_hist", []) if t > now_ms - 30 * DAY_MS]
    if last_ok and last_ok not in hist:
        hist.append(last_ok)
    streak = int(memory.get("streak", 0))
    seen_try = memory.get("try_seen")
    try_ok = None
    if last_try is not None:
        try_ok = last_ok is not None and last_ok >= last_try
        if last_try != seen_try:
            streak = 0 if try_ok else streak + 1
            memory["try_seen"] = last_try
        elif try_ok:
            streak = 0

    offsite = "unknown"
    n30 = len(hist)
    if sup_list:
        newest = max(sup_list, key=lambda b: b["date"])
        offsite = "yes" if any(loc not in LOCAL_LOCATIONS for loc in newest["locations"]) else "no"
        n30 = max(n30, sum(1 for b in sup_list if b["date"] > now_ms - 30 * DAY_MS))
        if status != SRC_OK:  # Supervisor is the only source
            last_ok = newest["date"]
    memory["ok_hist"] = sorted(hist)[-60:]
    memory["streak"] = streak
    return {
        "ok": last_ok,
        "try": last_try,
        "try_ok": try_ok,
        "streak": streak,
        "next": nxt,
        "n30": n30,
        "off": offsite,
        "from": source,
    }, SRC_OK
