"""Unload detaches the log handler, cancels background tasks, removes listeners (SPEC 3.14)."""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import patch

from homeassistant.config_entries import ConfigEntryState

from custom_components.smarthome_serwis import const as C


async def test_unload_cleans_up(hass, entry_factory, relay):
    entry = entry_factory()
    with patch.object(C, "HEARTBEAT_START_DELAY_MAX_S", 0), patch(
        "custom_components.smarthome_serwis.runtime.C.HEARTBEAT_START_DELAY_MAX_S", 0
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=False)
        for _ in range(20):
            if relay.heartbeats and relay.snapshots:
                break
            await asyncio.sleep(0.05)
    rt = entry.runtime_data
    assert rt.log_handler in logging.getLogger().handlers
    assert relay.heartbeats, "heartbeat runs right after setup"
    assert relay.snapshots, "first evaluation sends a snapshot"
    tasks = [t for t in entry._background_tasks]
    assert tasks
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.NOT_LOADED
    assert rt.log_handler not in logging.getLogger().handlers
    assert all(t.done() for t in tasks)
    assert rt._unsubs == []
    assert hass.states.get("switch.smarthome_serwis_udostepnianie").state == "unavailable"


async def test_setup_without_keys_fails(hass, relay):
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    entry = MockConfigEntry(domain=C.DOMAIN, data={C.CONF_AGENT_ID: "aX", C.CONF_RELAY_URL: "https://relay.test", C.CONF_PROTOCOL: 1})
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_ERROR


async def test_remove_entry_without_relay_still_wipes(hass, loaded_entry, relay, hass_storage):
    relay.fail = "down"
    await hass.config_entries.async_remove(loaded_entry.entry_id)
    await hass.async_block_till_done()
    assert C.STORE_KEYS not in hass_storage and not relay.unpairs
    from homeassistant.components.persistent_notification import _async_get_or_create_notifications  # noqa: PLC0415

    # No false promise: the client is told the server did not confirm.
    assert f"{C.DOMAIN}_unpair_failed" in _async_get_or_create_notifications(hass)
