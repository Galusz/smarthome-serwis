"""(epoch, counter) replay protection; restoring .storage from a week ago (SPEC 5.6, 3.14)."""

from __future__ import annotations

import copy

import pytest

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.protocol import container as Cn
from custom_components.smarthome_serwis.protocol.replay import ReplayGuard, Sender


def test_sender_epoch_random_counter_from_zero():
    a, b = Sender(), Sender()
    assert a.epoch != b.epoch and len(a.epoch) == 16
    assert [a.next()[1] for _ in range(3)] == [0, 1, 2]


def test_guard_persistence_roundtrip():
    g = ReplayGuard()
    g.accept("a1", "e" * 16, 5, 1000, 2000)
    g2 = ReplayGuard.from_dict(copy.deepcopy(g.to_dict()))
    with pytest.raises(ValueError):
        g2.accept("a1", "e" * 16, 5, 1000, 2000)
    g2.accept("a1", "e" * 16, 6, 1001, 2000)


async def test_backup_restore_new_epoch_accepted(hass, entry_factory, relay, team, hass_storage, no_loops, freezer):
    entry = entry_factory()
    assert await hass.config_entries.async_setup(entry.entry_id)
    rt = entry.runtime_data
    await rt.async_evaluate(force_snapshot=True)
    stale_storage = copy.deepcopy(hass_storage[C.STORE_STATE])  # ".storage from a week ago"
    old_env = relay.snapshots[-1]
    team.open(old_env, relay.agent_sign_pub)
    for _ in range(3):
        await rt.async_evaluate(force_snapshot=True)
        team.open(relay.snapshots[-1], relay.agent_sign_pub)
    old_epoch = Cn.parse(relay.snapshots[-1]).header["e"]
    # replaying an old envelope is rejected
    with pytest.raises(ValueError, match="replay"):  # fake Manager uses its own copy of the module
        team.open(old_env, relay.agent_sign_pub)
    # restore the backup and restart HA: counter restarts at 0 but with a fresh epoch
    assert await hass.config_entries.async_unload(entry.entry_id)
    hass_storage[C.STORE_STATE] = stale_storage
    assert await hass.config_entries.async_setup(entry.entry_id)
    rt2 = entry.runtime_data
    await rt2.async_evaluate(force_snapshot=True)
    hdr = Cn.parse(relay.snapshots[-1]).header
    assert hdr["e"] != old_epoch and hdr["c"] == 0
    assert team.open(relay.snapshots[-1], relay.agent_sign_pub).payload["v"] == 1
    await hass.config_entries.async_unload(entry.entry_id)
