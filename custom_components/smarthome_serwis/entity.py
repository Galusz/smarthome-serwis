"""Base entity: one service device "SmartHome Serwis" (SPEC 3.10)."""

from __future__ import annotations

from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity import Entity

from .const import AGENT_VERSION, DEFAULT_MANUFACTURER, DOMAIN, NOTIFY_TITLE, SIGNAL_UPDATED
from .runtime import AgentRuntime


class CareEntity(Entity):
    _attr_has_entity_name = True
    _attr_should_poll = False
    object_suffix: str = ""
    platform_domain: str = ""
    # Actions (report, sharing, text) make no sense once the installer ended care (relay 410).
    unavailable_when_ended: bool = False

    def __init__(self, runtime: AgentRuntime) -> None:
        self.runtime = runtime
        self._attr_unique_id = f"{runtime.agent_id}_{self.object_suffix}"
        # Stable, language-independent entity ids that the dashboard card YAML refers to.
        self.entity_id = f"{self.platform_domain}.smarthome_serwis_{self.object_suffix}"
        card = runtime.card
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, runtime.agent_id)},
            translation_key="care",  # "SmartHome Serwis" / "SmartHome Serwis"
            manufacturer=card.company if card and card.company else DEFAULT_MANUFACTURER,
            model=NOTIFY_TITLE,
            sw_version=AGENT_VERSION,
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def available(self) -> bool:
        return not (self.unavailable_when_ended and self.runtime.care_ended)

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(async_dispatcher_connect(self.hass, SIGNAL_UPDATED, self._handle_update))

    @callback
    def _handle_update(self) -> None:
        self.async_write_ha_state()
