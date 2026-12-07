"""Find entities through the entity registry (never by entity_id, which users rename)."""

from __future__ import annotations

from collections.abc import Iterable

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er


def entities_by_platform(
    hass: HomeAssistant, platform: str, *, translation_key: str | None = None, domain: str | None = None
) -> list[er.RegistryEntry]:
    reg = er.async_get(hass)
    out = []
    for entry in reg.entities.values():
        if entry.platform != platform:
            continue
        if domain is not None and entry.domain != domain:
            continue
        if translation_key is not None and entry.translation_key != translation_key:
            continue
        out.append(entry)
    return out


def first_enabled(entries: Iterable[er.RegistryEntry]) -> er.RegistryEntry | None:
    for entry in entries:
        if entry.disabled_by is None:
            return entry
    return None


def any_disabled(entries: Iterable[er.RegistryEntry]) -> bool:
    return any(e.disabled_by is not None for e in entries)
