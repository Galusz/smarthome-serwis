"""Problem description field (max 200 characters)."""

from __future__ import annotations

from homeassistant.components.text import TextEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import CLIENT_REPORT_MAX
from .entity import CareEntity


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddConfigEntryEntitiesCallback) -> None:
    async_add_entities([ProblemText(entry.runtime_data)])


class ProblemText(CareEntity, TextEntity):
    object_suffix = "opis_problemu"
    unavailable_when_ended = True
    platform_domain = "text"
    _attr_translation_key = "problem"
    _attr_native_max = CLIENT_REPORT_MAX
    _attr_native_min = 0

    def __init__(self, runtime) -> None:
        super().__init__(runtime)
        self._attr_native_value = ""
        runtime.problem_text = self

    async def async_set_value(self, value: str) -> None:
        self._attr_native_value = value[:CLIENT_REPORT_MAX]
        self.async_write_ha_state()

    def clear(self) -> None:
        self._attr_native_value = ""
        if self.hass is not None:
            self.async_write_ha_state()
