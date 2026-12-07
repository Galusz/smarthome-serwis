"""Config flow: user -> pair (progress, QR + code) -> sas -> finish (progress) -> entry (SPEC 3.3)."""

from __future__ import annotations

import asyncio
import logging
import time
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import voluptuous as vol
from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
)

from . import const as C
from .alerts.engine import new_state
from .pairing_client import AgentPairing, PairingAborted, PairingResult
from .protocol.encoding import b64e
from .protocol.pairing import build_unpair
from .protocol.replay import Sender
from .qr import async_register_qr, revoke_qr
from .runtime import entry_title
from .store import AgentStores
from .transport import RelayClient, RelayError

_LOGGER = logging.getLogger(__name__)

DASHBOARD_CARD = """type: entities
title: {title}
entities:
  - sensor.opieka_serwisowa_instalator
  - sensor.opieka_serwisowa_opieka_do
  - sensor.opieka_serwisowa_ostatnie_sprawdzenie
  - text.opieka_serwisowa_opis_problemu
  - button.opieka_serwisowa_zglos_problem
  - switch.opieka_serwisowa_udostepnianie"""


def dashboard_card(hass) -> str:
    pl = (hass.config.language or "").lower().startswith("pl")
    return DASHBOARD_CARD.replace("{title}", "Pod opieką" if pl else "Under care")


def _level_selector() -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(options=list(C.LEVELS), translation_key="level", mode=SelectSelectorMode.LIST)
    )


def _relay_url_ok(url: str) -> bool:
    """https:// always; plain http:// only for a local development relay (the token would travel in clear)."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if not parsed.hostname or parsed.username or parsed.password:
        return False
    if parsed.scheme == "https":
        return True
    if parsed.scheme != "http":
        return False
    if parsed.hostname == "localhost":
        return True
    try:
        ip = ip_address(parsed.hostname)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


class SmartHomeSerwisConfigFlow(ConfigFlow, domain=C.DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._options: dict[str, Any] = {}
        self._relay_url = C.DEFAULT_RELAY_URL
        self._pairing: AgentPairing | None = None
        self._task: asyncio.Task | None = None
        self._qr_path: str | None = None
        self._abort_reason = "protocol_error"
        self._result: PairingResult | None = None
        self._finished = False

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return SmartHomeSerwisOptionsFlow()

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="already_configured")
        errors: dict[str, str] = {}
        if user_input is not None:
            if not user_input.get(C.CONF_CONSENT):
                errors["base"] = "consent_required"
            else:
                self._options = {
                    C.CONF_LEVEL: user_input.get(C.CONF_LEVEL, C.LEVEL_BASIC),
                    C.CONF_SHARE_URL: bool(user_input.get(C.CONF_SHARE_URL, False)),
                    C.CONF_PAUSED: False,
                }
                url = str(user_input.get(C.CONF_RELAY_URL) or C.DEFAULT_RELAY_URL).strip().rstrip("/")
                if not _relay_url_ok(url):
                    errors[C.CONF_RELAY_URL] = "invalid_url"
                else:
                    self._relay_url = url
                    return await self.async_step_pair()
        fields: dict[Any, Any] = {
            vol.Required(C.CONF_LEVEL, default=C.LEVEL_BASIC): _level_selector(),
            vol.Required(C.CONF_SHARE_URL, default=False): BooleanSelector(),
            vol.Required(C.CONF_CONSENT, default=False): BooleanSelector(),
        }
        if self.show_advanced_options:
            fields[vol.Optional(C.CONF_RELAY_URL, default=C.DEFAULT_RELAY_URL)] = TextSelector()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={"privacy_url": C.PRIVACY_URL},
        )

    async def async_step_pair(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if self._pairing is None:
            client = RelayClient(async_get_clientsession(self.hass), self._relay_url)
            self._pairing = AgentPairing(client, agent_ver=C.AGENT_VERSION, ha_ver=HA_VERSION)
            try:
                await self._pairing.start()
            except PairingAborted as err:
                return self.async_abort(reason=err.reason)
            except Exception:  # noqa: BLE001 - an odd relay answer must end the flow, not give HTTP 500
                _LOGGER.exception("Unexpected error starting pairing")
                return self.async_abort(reason="protocol_error")
            self._qr_path = await async_register_qr(self.hass, self._link, C.PAIR_CODE_TTL_S)
        if self._task is None:
            self._task = self.hass.async_create_task(self._pairing.wait_for_bundle(), eager_start=False)
        if not self._task.done():
            return self.async_show_progress(
                step_id="pair",
                progress_action="pair",
                progress_task=self._task,
                description_placeholders={"code": self._pairing.code_display, "qr": self._qr_path or ""},
            )
        task, self._task = self._task, None
        revoke_qr(self.hass, self._qr_path)
        try:
            task.result()
        except PairingAborted as err:
            self._abort_reason = err.reason
            return self.async_show_progress_done(next_step_id="failed")
        except Exception:  # noqa: BLE001 - see async_step_pair
            _LOGGER.exception("Unexpected error while pairing")
            self._abort_reason = "protocol_error"
            return self.async_show_progress_done(next_step_id="failed")
        return self.async_show_progress_done(next_step_id="sas")

    @property
    def _link(self) -> str:
        assert self._pairing is not None
        return f"{self._relay_url}/p#v1.{self._pairing.code}"

    async def async_step_failed(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        self._finished = True
        return self.async_abort(reason=self._abort_reason)

    async def async_step_sas(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._pairing is not None
        if user_input is not None:
            if user_input.get("match") == "same":
                return await self.async_step_finish()
            self._finished = True
            await self._pairing.abort("sas_mismatch")
            return self.async_abort(reason="sas_mismatch")
        schema = vol.Schema(
            {
                vol.Required("match"): SelectSelector(
                    SelectSelectorConfig(options=["same", "different"], translation_key="sas_match",
                                         mode=SelectSelectorMode.LIST)
                )
            }
        )
        return self.async_show_form(step_id="sas", data_schema=schema, description_placeholders={"sas": self._pairing.sas})

    async def async_step_finish(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._pairing is not None
        if self._task is None:
            self._task = self.hass.async_create_task(self._pairing.confirm(), eager_start=False)
        if not self._task.done():
            return self.async_show_progress(step_id="finish", progress_action="finish", progress_task=self._task)
        task, self._task = self._task, None
        try:
            self._result = task.result()
        except PairingAborted as err:
            self._abort_reason = err.reason
            return self.async_show_progress_done(next_step_id="failed")
        except Exception:  # noqa: BLE001 - see async_step_pair
            _LOGGER.exception("Unexpected error while confirming pairing")
            self._abort_reason = "protocol_error"
            return self.async_show_progress_done(next_step_id="failed")
        return self.async_show_progress_done(next_step_id="create")

    async def async_step_create(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        result = self._result
        assert result is not None
        self._finished = True
        await self.async_set_unique_id(result.agent_id)
        self._abort_if_unique_id_configured()
        if self._async_current_entries(include_ignore=False):
            # A second flow finished after the first one created the entry. Saving its keys would overwrite
            # the running entry's keys (Store is shared), so unpair the extra agent and stop here.
            self.hass.async_create_background_task(self._unpair_extra(result), f"{C.DOMAIN} unpair duplicate")
            return self.async_abort(reason="already_configured")
        bundle = result.bundle
        stores = AgentStores(self.hass)
        await stores.async_save_keys({"agent_seed": b64e(result.agent_seed), "agent_token": result.agent_token})
        stores.state_data = {
            "owner_sign_pub": b64e(bundle.owner_sign_pub),
            "team_id": bundle.team_id,
            "dl": b64e(bundle.device_list.raw),
            "card": b64e(bundle.card.raw),
            "alerts": new_state(),
            "since": {},
            "backup": {},
            "mon": {},
        }
        await stores.async_save_state_now()
        company = bundle.card.company or "instalator"
        pl = (self.hass.config.language or "").lower().startswith("pl")
        persistent_notification.async_create(
            self.hass,
            f"Twój dom jest pod opieką **{company}**. Ustawienia → Urządzenia i usługi → SmartHome Serwis Opieka."
            if pl else
            f"Your home is now cared for by **{bundle.card.company or 'your installer'}**. "
            "Settings → Devices & services → SmartHome Serwis Opieka.",
            title=C.NOTIFY_TITLE,
            notification_id=f"{C.DOMAIN}_paired",
        )
        return self.async_create_entry(
            title=entry_title(bundle.card.company),
            data={C.CONF_AGENT_ID: result.agent_id, C.CONF_RELAY_URL: self._relay_url, C.CONF_PROTOCOL: C.PROTOCOL},
            options=self._options,
        )

    async def _unpair_extra(self, result: PairingResult) -> None:
        env = build_unpair(agent_id=result.agent_id, agent_seed=result.agent_seed, epoch=Sender().epoch, counter=0,
                           ts=int(time.time() * 1000))
        client = RelayClient(async_get_clientsession(self.hass), self._relay_url)
        try:
            await client.unpair(result.agent_token, env, timeout=C.UNPAIR_TIMEOUT_S)
        except RelayError as err:
            _LOGGER.debug("unpair of the duplicate agent not delivered: %s", err)

    @callback
    def async_remove(self) -> None:
        """Flow closed by the user: cancel polling and tell the relay (best effort)."""
        if self._task is not None and not self._task.done():
            self._task.cancel()
        revoke_qr(self.hass, self._qr_path)
        if self._pairing is not None and self._pairing.session_id and not self._finished:
            self.hass.async_create_background_task(self._pairing.abort("cancel"), f"{C.DOMAIN} pairing abort")


class SmartHomeSerwisOptionsFlow(OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(step_id="init", menu_options=["sharing", "show_card", "disconnect"])

    async def async_step_sharing(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        opts = self.config_entry.options
        if user_input is not None:
            return self.async_create_entry(
                data={
                    **opts,
                    C.CONF_LEVEL: user_input[C.CONF_LEVEL],
                    C.CONF_SHARE_URL: bool(user_input[C.CONF_SHARE_URL]),
                    C.CONF_PAUSED: bool(user_input[C.CONF_PAUSED]),
                }
            )
        schema = vol.Schema(
            {
                vol.Required(C.CONF_LEVEL, default=opts.get(C.CONF_LEVEL, C.LEVEL_BASIC)): _level_selector(),
                vol.Required(C.CONF_SHARE_URL, default=opts.get(C.CONF_SHARE_URL, False)): BooleanSelector(),
                vol.Required(C.CONF_PAUSED, default=opts.get(C.CONF_PAUSED, False)): BooleanSelector(),
            }
        )
        return self.async_show_form(step_id="sharing", data_schema=schema)

    async def async_step_show_card(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="show_card", data_schema=vol.Schema({}),
                                    description_placeholders={"card": dashboard_card(self.hass)})

    async def async_step_disconnect(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            if not user_input.get("confirm"):
                return self.async_abort(reason="not_disconnected")
            # Removing the entry runs async_remove_entry: signed unpair (5 s) + wipe of both Stores.
            # Wait for it, so "disconnected" is only said once the server confirmed it.
            await self.hass.config_entries.async_remove(self.config_entry.entry_id)
            delivered = self.hass.data.pop(C.UNPAIR_RESULT_KEY, True)
            return self.async_abort(reason="disconnected" if delivered else "disconnected_offline")
        return self.async_show_form(step_id="disconnect",
                                    data_schema=vol.Schema({vol.Required("confirm", default=False): BooleanSelector()}))
