"""'Report a problem' button: sends client_report + fresh snapshot, clears the text field."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .entity import CareEntity


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddConfigEntryEntitiesCallback) -> None:
    async_add_entities([ReportButton(entry.runtime_data)])


class ReportButton(CareEntity, ButtonEntity):
    object_suffix = "zglos_problem"
    unavailable_when_ended = True
    platform_domain = "button"
    _attr_translation_key = "report"

    async def async_press(self) -> None:
        from . import async_send_report  # noqa: PLC0415 - avoid an import cycle

        field = getattr(self.runtime, "problem_text", None)
        text = (field.native_value if field else "") or ""
        await async_send_report(self.hass, self.runtime, text or "Zgłoszenie bez opisu", "button")
        if field:
            field.clear()
