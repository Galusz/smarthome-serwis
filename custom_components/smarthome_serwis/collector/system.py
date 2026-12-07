"""HA version, installation type, Python, OS, Supervisor, timezone."""

from __future__ import annotations

import platform

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.system_info import async_get_system_info

_TYPES = {
    "Home Assistant OS": "haos",
    "Home Assistant Supervised": "supervised",
    "Home Assistant Container": "container",
    "Unsupported Third Party Container": "container",
    "Home Assistant Core": "core",
}


async def collect_system(hass: HomeAssistant) -> dict:
    info = await async_get_system_info(hass)
    install = _TYPES.get(info.get("installation_type", ""), "core")
    host_os = info.get("host_os") or ""
    os_ver = host_os.rsplit(" ", 1)[-1] if host_os else info.get("os_version")
    return {
        "ver": HA_VERSION,
        "type": install,
        "py": info.get("python_version") or platform.python_version(),
        "os": os_ver,
        "sup": info.get("supervisor"),
        "tz": str(hass.config.time_zone),
    }
