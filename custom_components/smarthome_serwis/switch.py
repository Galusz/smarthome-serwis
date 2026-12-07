"""Sharing switch: off = pause (heartbeat continues, content does not flow)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import CONF_PAUSED
from .entity import CareEntity


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddConfigEntryEntitiesCallback) -> None:
    async_add_entities([SharingSwitch(entry.runtime_data)])


class SharingSwitch(CareEntity, SwitchEntity):
    object_suffix = "udostepnianie"
    unavailable_when_ended = True
    platform_domain = "switch"
    _attr_translation_key = "sharing"

    @property
    def is_on(self) -> bool:
        return not self.runtime.paused

    async def async_turn_on(self, **kwargs: Any) -> None:
        self._set(False)

    async def async_turn_off(self, **kwargs: Any) -> None:
        self._set(True)

    def _set(self, paused: bool) -> None:
        entry = self.runtime.entry
        self.hass.config_entries.async_update_entry(entry, options={**entry.options, CONF_PAUSED: paused})
        self.async_write_ha_state()
