"""Supervisor access through hassio's aiohasupervisor client (imports inside functions)."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)


def is_supervised(hass: HomeAssistant) -> bool:
    try:
        from homeassistant.helpers.hassio import is_hassio  # noqa: PLC0415
    except ImportError:  # pragma: no cover - very old cores
        return False
    return is_hassio(hass)


def _client(hass: HomeAssistant) -> Any | None:
    if not is_supervised(hass):
        return None
    try:
        from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        return None
    return get_supervisor_client(hass)


async def host_disk(hass: HomeAssistant) -> dict[str, float] | None:
    client = _client(hass)
    if client is None:
        return None
    info = await client.host.info()
    return {"total": float(info.disk_total), "used": float(info.disk_used), "free": float(info.disk_free)}


async def core_memory_percent(hass: HomeAssistant) -> float | None:
    client = _client(hass)
    if client is None:
        return None
    stats = await client.homeassistant.stats()
    return float(stats.memory_percent)


async def backups(hass: HomeAssistant) -> list[dict[str, Any]] | None:
    """[{date_ms, locations: set[str|None]}] from the Supervisor backup list."""
    client = _client(hass)
    if client is None:
        return None
    out = []
    for b in await client.backups.list():
        locations: set[str | None] = set()
        attrs = getattr(b, "location_attributes", None) or {}
        locations.update(attrs.keys())
        loc = getattr(b, "location", None)
        if isinstance(loc, (list, set, tuple)):
            locations.update(loc)
        elif loc is not None or not locations:
            locations.add(loc)
        out.append({"date": int(b.date.timestamp() * 1000), "locations": locations})
    return out


async def resolution(hass: HomeAssistant) -> dict[str, list[str]] | None:
    client = _client(hass)
    if client is None:
        return None
    info = await client.resolution.info()
    return {
        "unhealthy": sorted(str(getattr(x, "value", x)) for x in info.unhealthy),
        "unsupported": sorted(str(getattr(x, "value", x)) for x in info.unsupported),
    }
