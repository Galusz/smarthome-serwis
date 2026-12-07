"""SmartHome Serwis Opieka: end-to-end encrypted technical monitoring for an installer.

Outbound-only connection to the relay; the relay never sees content (SPEC 3, 5).
"""

from __future__ import annotations

import logging

import voluptuous as vol

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall, callback
from homeassistant.exceptions import ConfigEntryError, HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from . import const as C
from .protocol.container import ContainerError
from .protocol.encoding import EncodingError, b64d
from .protocol.pairing import PairingError, build_unpair
from .protocol.replay import Sender
from .repairs import async_clear_all
from .runtime import AgentRuntime, now_ms
from .store import AgentStores
from .transport import RelayClient, RelayError

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.SENSOR, Platform.SWITCH, Platform.TEXT]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(C.DOMAIN)

type SmartHomeConfigEntry = ConfigEntry[AgentRuntime]

SERVICE_SCHEMA = vol.Schema({vol.Required(C.ATTR_MESSAGE): vol.All(cv.string, vol.Length(min=1, max=C.CLIENT_REPORT_MAX))})


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async def _report(call: ServiceCall) -> None:
        entries = hass.config_entries.async_loaded_entries(C.DOMAIN)
        if not entries:
            raise ServiceValidationError(translation_domain=C.DOMAIN, translation_key="not_paired")
        await async_send_report(hass, entries[0].runtime_data, call.data[C.ATTR_MESSAGE], "service")

    hass.services.async_register(C.DOMAIN, C.SERVICE_REPORT, _report, schema=SERVICE_SCHEMA)
    return True


async def async_send_report(hass: HomeAssistant, runtime: AgentRuntime, message: str, source: str) -> None:
    message = " ".join(message.split())
    if not message:
        raise ServiceValidationError(translation_domain=C.DOMAIN, translation_key="empty_report")
    if runtime.paused:
        raise ServiceValidationError(translation_domain=C.DOMAIN, translation_key="paused")
    result = await runtime.async_client_report(message, source)
    if result == "ended":
        raise ServiceValidationError(translation_domain=C.DOMAIN, translation_key="care_ended")
    if result == "failed":
        raise HomeAssistantError(translation_domain=C.DOMAIN, translation_key="report_failed")
    runtime.request_snapshot(C.SNAPSHOT_AFTER_ALERT_S)
    card = runtime.card
    pl = notify_lang(hass) == "pl"
    company = (card.company if card else "") or ("instalator" if pl else "your installer")
    if result == "sent":
        hours = (f" Instalator odezwie się w godzinach: {card.hours}." if pl else f" Your installer replies during: {card.hours}.") \
            if card and card.hours else ""
        text = (f"Zgłoszenie wysłane do **{company}**." if pl else f"Report sent to **{company}**.") + hours
    else:
        text = (f"Brak połączenia z internetem. Zgłoszenie zapisane – wyślemy je do **{company}**, gdy połączenie wróci."
                if pl else f"No internet connection. The report is saved and will be sent to **{company}** when the connection is back.")
    persistent_notification.async_create(hass, text, title=C.NOTIFY_TITLE, notification_id=f"{C.DOMAIN}_report")


def notify_lang(hass: HomeAssistant) -> str:
    """Language of runtime notifications: Polish for Polish HA, English otherwise."""
    return "pl" if (hass.config.language or "").lower().startswith("pl") else "en"


async def async_setup_entry(hass: HomeAssistant, entry: SmartHomeConfigEntry) -> bool:
    stores = AgentStores(hass)
    keys, state = await stores.async_load()
    if not keys or not state.get("dl"):
        raise ConfigEntryError(translation_domain=C.DOMAIN, translation_key="keys_missing")
    try:
        runtime = AgentRuntime(hass, entry, stores, keys)
    except (PairingError, EncodingError, ContainerError, KeyError) as err:
        raise ConfigEntryError(translation_domain=C.DOMAIN, translation_key="keys_missing") from err
    entry.runtime_data = runtime
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_options_updated))
    await runtime.async_start()  # heartbeat runs at once; alerts wait for the grace period
    return True


async def _options_updated(hass: HomeAssistant, entry: SmartHomeConfigEntry) -> None:
    entry.runtime_data.options_changed()


async def async_unload_entry(hass: HomeAssistant, entry: SmartHomeConfigEntry) -> bool:
    runtime = entry.runtime_data
    await runtime.async_stop()
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Signed ``unpair`` (5 s timeout), then wipe keys and state (SPEC 3.10)."""
    stores = AgentStores(hass)
    keys, _ = await stores.async_load()
    delivered = not keys
    if keys:
        try:
            seed = b64d(keys["agent_seed"], expected_len=32)
            env = build_unpair(agent_id=entry.data[C.CONF_AGENT_ID], agent_seed=seed, epoch=Sender().epoch,
                               counter=0, ts=now_ms())
            client = RelayClient(async_get_clientsession(hass), entry.data[C.CONF_RELAY_URL])
            await client.unpair(keys["agent_token"], env, timeout=C.UNPAIR_TIMEOUT_S)
            delivered = True
        except (RelayError, EncodingError, KeyError) as err:
            _LOGGER.debug("unpair not delivered: %s", err)
    await stores.async_remove()
    hass.data[C.UNPAIR_RESULT_KEY] = delivered
    async_clear_all(hass)
    persistent_notification.async_dismiss(hass, f"{C.DOMAIN}_paired")
    if not delivered:
        # Local keys are gone, so HA can no longer sign the request: say so
        # instead of promising that the server deleted the data.
        pl = notify_lang(hass) == "pl"
        persistent_notification.async_create(
            hass,
            "Integracja usunięta z tego systemu, ale serwer instalatora nie potwierdził odłączenia (brak internetu). "
            "Poproś instalatora o usunięcie domu w aplikacji Manager." if pl else
            "The integration was removed here, but the installer's server did not confirm the disconnection (no internet). "
            "Ask your installer to remove the home in the Manager app.",
            title=C.NOTIFY_TITLE,
            notification_id=f"{C.DOMAIN}_unpair_failed",
        )


@callback
def get_runtime(hass: HomeAssistant) -> AgentRuntime | None:
    entries = hass.config_entries.async_loaded_entries(C.DOMAIN)
    return entries[0].runtime_data if entries else None
