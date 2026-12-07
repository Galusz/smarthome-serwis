"""Helpers to create registry devices/entities and states in tests."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry


def add_entry(hass: HomeAssistant, domain: str, **kw) -> MockConfigEntry:
    entry = MockConfigEntry(domain=domain, title=kw.pop("title", domain), **kw)
    entry.add_to_hass(hass)
    return entry


def add_device(hass: HomeAssistant, entry: MockConfigEntry, ident: str, *, manufacturer="LUMI", model="lumi.sensor_wleak.aq1",
               name=None, area_id=None, **kw) -> dr.DeviceEntry:
    return dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={(entry.domain, ident)}, manufacturer=manufacturer, model=model,
        name=name or ident, suggested_area=area_id, **kw)


def add_entity(hass: HomeAssistant, entry: MockConfigEntry, domain: str, unique_id: str, state: str, attrs=None, *,
               device: dr.DeviceEntry | None = None, platform: str | None = None, **kw) -> str:
    ent = er.async_get(hass).async_get_or_create(
        domain, platform or entry.domain, unique_id, config_entry=entry, device_id=device.id if device else None, **kw)
    hass.states.async_set(ent.entity_id, state, attrs or {})
    return ent.entity_id
