"""Disk, RAM, recorder database, Supervisor resolution (SPEC 3.4)."""

from __future__ import annotations

import os

from homeassistant.core import HomeAssistant

from ..adapters import container, supervisor
from ..const import SRC_ERROR, SRC_OK, SRC_UNAVAILABLE


async def collect_resources(hass: HomeAssistant) -> tuple[dict, dict[str, str]]:
    src: dict[str, str] = {}
    res: dict = {}
    disk = mem = None
    if supervisor.is_supervised(hass):
        try:
            disk = await supervisor.host_disk(hass)
            mem = await supervisor.core_memory_percent(hass)
            src["supervisor"] = SRC_OK
        except Exception:  # noqa: BLE001 - adapter boundary
            src["supervisor"] = SRC_ERROR
    else:
        src["supervisor"] = SRC_UNAVAILABLE
    if disk is None:
        disk = await hass.async_add_executor_job(container.disk_usage, hass.config.config_dir)
    if mem is None:
        mem = await hass.async_add_executor_job(container.memory_percent)
    if disk and disk["total"] > 0:
        res["disk_pct"] = round(100.0 * disk["used"] / disk["total"], 1)
        res["disk_free_gb"] = round(disk["free"], 1)
    if mem is not None:
        res["mem_pct"] = round(mem)
    db_path = os.path.join(hass.config.config_dir, "home-assistant_v2.db")
    size = await hass.async_add_executor_job(container.file_size_mb, db_path)
    if size is not None:
        res["db_mb"] = round(size)
        res["db"] = "sqlite"
        src["recorder"] = SRC_OK
    else:
        res["db"] = "other" if "recorder" in hass.config.components else "none"
        src["recorder"] = SRC_UNAVAILABLE
    return res, src


async def collect_resolution(hass: HomeAssistant) -> dict | None:
    if not supervisor.is_supervised(hass):
        return None
    return await supervisor.resolution(hass)
