"""Fixtures: fake team (Manager), fake relay, a paired config entry."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator
from unittest.mock import patch

import pytest
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
from homeassistant.core import CoreState
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.alerts.engine import new_state
from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.protocol.encoding import b64e
from tests.fake_relay import RELAY, FakeRelay
from tools.fake_manager import FakeTeam


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


@pytest.fixture
def team() -> FakeTeam:
    return FakeTeam(n_devices=2)


@pytest.fixture
def relay(aioclient_mock, team) -> FakeRelay:
    return FakeRelay(team).install(aioclient_mock)


@pytest.fixture
def no_loops():
    """Run the runtime without its background loops; tests drive it step by step."""

    async def _idle(self):
        return None

    with patch("custom_components.smarthome_serwis.runtime.AgentRuntime._heartbeat_loop", _idle), patch(
        "custom_components.smarthome_serwis.runtime.AgentRuntime._work_loop", _idle
    ):
        yield


def make_paired_storage(hass_storage: dict, relay: FakeRelay, team: FakeTeam) -> tuple[str, bytes]:
    seed = os.urandom(32)
    pub = K.ed25519_public(seed)
    agent_id = K.agent_id_from_sign_pub(pub)
    token = b64e(os.urandom(32))
    relay.agent_token, relay.agent_sign_pub = token, pub
    hass_storage[C.STORE_KEYS] = {"version": 1, "minor_version": 1, "key": C.STORE_KEYS,
                                  "data": {"agent_seed": b64e(seed), "agent_token": token}}
    hass_storage[C.STORE_STATE] = {"version": 1, "minor_version": 1, "key": C.STORE_STATE, "data": {
        "owner_sign_pub": b64e(team.owner_pub), "team_id": team.team_id, "dl": b64e(team.dl_bytes()),
        "card": b64e(team.card_bytes()), "alerts": new_state(), "since": {}, "backup": {}, "mon": {}}}
    return agent_id, seed


@pytest.fixture
def entry_factory(hass, hass_storage, relay, team):
    def _make(options: dict | None = None) -> MockConfigEntry:
        agent_id, _ = make_paired_storage(hass_storage, relay, team)
        entry = MockConfigEntry(
            domain=C.DOMAIN, unique_id=agent_id, title="SmartHome Serwis (Marek Elektro)",
            data={C.CONF_AGENT_ID: agent_id, C.CONF_RELAY_URL: RELAY, C.CONF_PROTOCOL: 1},
            options={C.CONF_LEVEL: C.LEVEL_BASIC, C.CONF_SHARE_URL: False, C.CONF_PAUSED: False, **(options or {})},
        )
        entry.add_to_hass(hass)
        return entry

    return _make


@pytest.fixture
async def loaded_entry(hass, entry_factory, no_loops) -> AsyncGenerator[MockConfigEntry]:
    """Entry set up during HA boot (as after an HA restart), then HA reports started."""
    entry = entry_factory()
    hass.set_state(CoreState.not_running)
    assert await hass.config_entries.async_setup(entry.entry_id)
    hass.set_state(CoreState.running)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STARTED)
    await hass.async_block_till_done()
    yield entry
    if entry.state.recoverable and entry.state.name == "LOADED":
        await hass.config_entries.async_unload(entry.entry_id)
