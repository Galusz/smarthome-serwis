"""Collect raw data from HA. Each source reports ok/unavailable/disabled/error (SPEC 3.4).

Missing data is never treated as "no problem": rules skip sources that are not ``ok``.
Fields starting with ``_`` are internal (Full level only, or engine only) and are mapped
or dropped by :mod:`..snapshot`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from homeassistant.core import HomeAssistant

from ..const import SRC_ERROR, SRC_OK
from ..loghandler import LogStats
from .backup import collect_backup
from .certs import collect_certs
from .coordinators import collect_coordinators
from .devices import DeviceInfoRow, collect_devices
from .entries import collect_entries
from .repairs import collect_repairs
from .resources import collect_resolution, collect_resources
from .system import collect_system
from .tracker import SinceTracker
from .updates import collect_updates

_LOGGER = logging.getLogger(__name__)


@dataclass
class Collected:
    now: int
    system: dict[str, Any] = field(default_factory=dict)
    src: dict[str, str] = field(default_factory=dict)
    updates: list[dict] = field(default_factory=list)
    repairs: list[dict] = field(default_factory=list)
    entries: list[dict] = field(default_factory=list)
    devices: dict[str, Any] = field(default_factory=lambda: {"n": 0, "by": {}, "un": [], "inv": []})
    device_rows: dict[str, DeviceInfoRow] = field(default_factory=dict)
    coords: list[dict] = field(default_factory=list)
    batteries: list[dict] = field(default_factory=list)
    backup: dict | None = None
    res: dict[str, Any] = field(default_factory=dict)
    sup: dict | None = None
    logs: dict[str, dict] = field(default_factory=dict)
    certs: list[dict] = field(default_factory=list)
    url: str | None = None


@dataclass
class CollectContext:
    tracker: SinceTracker
    log_stats: LogStats
    backup_memory: dict
    system_cache: dict = field(default_factory=dict)


def _debug(source: str) -> None:
    _LOGGER.debug("collector %s failed", source, exc_info=True, extra={"_shs_self": True})


async def collect(hass: HomeAssistant, ctx: CollectContext, now_ms: int, *, full_level: bool, share_url: bool) -> Collected:
    c = Collected(now=now_ms)
    src = c.src

    try:
        if not ctx.system_cache or now_ms - ctx.system_cache.get("_at", 0) > 6 * 3600 * 1000:
            ctx.system_cache = {**await collect_system(hass), "_at": now_ms}
        c.system = {k: v for k, v in ctx.system_cache.items() if not k.startswith("_")}
    except Exception:  # noqa: BLE001
        _debug("system")
        c.system = {}

    for name, func in (("updates", lambda: collect_updates(hass)), ("repairs", lambda: collect_repairs(hass))):
        try:
            setattr(c, name, func())
        except Exception:  # noqa: BLE001
            _debug(name)
    try:
        c.entries = collect_entries(hass, ctx.tracker, now_ms)
    except Exception:  # noqa: BLE001
        _debug("entries")
    try:
        c.devices, c.batteries, c.device_rows = collect_devices(hass, now_ms)
    except Exception:  # noqa: BLE001
        _debug("devices")
    try:
        c.coords, coord_src = collect_coordinators(hass, ctx.tracker, now_ms, c.devices)
        src.update(coord_src)
    except Exception:  # noqa: BLE001
        _debug("coordinators")
        src.update({"zwave": SRC_ERROR, "z2m": SRC_ERROR})
    try:
        c.backup, src["backup"] = await collect_backup(hass, ctx.backup_memory, now_ms)
    except Exception:  # noqa: BLE001
        _debug("backup")
        src["backup"] = SRC_ERROR
    try:
        c.res, res_src = await collect_resources(hass)
        src.update(res_src)
    except Exception:  # noqa: BLE001
        _debug("resources")
        src.setdefault("supervisor", SRC_ERROR)
        src["recorder"] = SRC_ERROR
    if src.get("supervisor") == SRC_OK:
        try:
            c.sup = await collect_resolution(hass)
        except Exception:  # noqa: BLE001
            _debug("resolution")
            src["supervisor"] = SRC_ERROR
    try:
        c.logs = ctx.log_stats.summary(now_ms // 60_000, include_templates=full_level)
        src["logs"] = SRC_OK
    except Exception:  # noqa: BLE001
        _debug("logs")
        src["logs"] = SRC_ERROR
    try:
        c.certs = collect_certs(hass, now_ms)
    except Exception:  # noqa: BLE001
        _debug("certs")
    if share_url:
        c.url = hass.config.external_url
    for key in ("supervisor", "backup", "recorder", "logs", "zwave", "z2m"):
        src.setdefault(key, SRC_ERROR)
    return c
