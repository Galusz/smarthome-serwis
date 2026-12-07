"""Last check, installer, care until (SPEC 3.10)."""

from __future__ import annotations

from datetime import date, datetime

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.util import dt as dt_util

from .entity import CareEntity

# Attribute keys stay Polish (users' templates and cards may read them); the values follow HA's language.
CARE_LABELS = {
    "pl": {"basic": "Podstawowa", "premium": "Premium", "none": "Bez opieki"},
    "en": {"basic": "Basic", "premium": "Premium", "none": "No care"},
}


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddConfigEntryEntitiesCallback) -> None:
    rt = entry.runtime_data
    async_add_entities([LastCheckSensor(rt), InstallerSensor(rt), CareUntilSensor(rt)])


class LastCheckSensor(CareEntity, SensorEntity):
    object_suffix = "ostatnie_sprawdzenie"
    platform_domain = "sensor"
    _attr_translation_key = "last_check"
    _attr_device_class = SensorDeviceClass.TIMESTAMP

    @property
    def native_value(self) -> datetime | None:
        t = self.runtime.last_snapshot_at
        return dt_util.utc_from_timestamp(t / 1000) if t else None


class InstallerSensor(CareEntity, SensorEntity):
    object_suffix = "instalator"
    platform_domain = "sensor"
    _attr_translation_key = "installer"

    @property
    def native_value(self) -> str | None:
        card = self.runtime.card
        return card.company if card else None

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        card = self.runtime.card
        if card is None:
            return {}
        return {"telefon": card.phone, "email": card.email, "godziny": card.hours, "kontakt_awaryjny": card.emergency}


class CareUntilSensor(CareEntity, SensorEntity):
    object_suffix = "serwis_do"
    platform_domain = "sensor"
    _attr_translation_key = "care_until"
    _attr_device_class = SensorDeviceClass.DATE

    @property
    def native_value(self) -> date | None:
        card = self.runtime.card
        if card is None or not card.care_until:
            return None
        try:
            return date.fromisoformat(card.care_until)
        except ValueError:
            return None

    @property
    def extra_state_attributes(self) -> dict[str, str]:
        from . import notify_lang  # noqa: PLC0415 - avoid an import cycle

        card = self.runtime.card
        labels = CARE_LABELS[notify_lang(self.hass)]
        return {"poziom": labels.get(card.care if card else "none", labels["none"])}
