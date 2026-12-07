"""10k state_changed events through the @callback filter in < 50 ms (SPEC 3.14)."""

from __future__ import annotations

import time

from homeassistant.core import State

from custom_components.smarthome_serwis.runtime import state_change_filter


def test_filter_speed_and_semantics():
    on, off, un = State("light.a", "on"), State("light.a", "off"), State("light.a", "unavailable")
    events = []
    for i in range(10_000):
        if i % 100 == 0:
            events.append({"entity_id": "light.a", "old_state": on, "new_state": un})
        else:
            events.append({"entity_id": f"sensor.s{i}", "old_state": on, "new_state": off})
    start = time.perf_counter()
    hits = sum(1 for e in events if state_change_filter(e))
    assert time.perf_counter() - start < 0.05
    assert hits == 100
    assert state_change_filter({"entity_id": "update.x", "old_state": on, "new_state": on})
    assert state_change_filter({"entity_id": "light.a", "old_state": un, "new_state": on})
    assert not state_change_filter({"entity_id": "light.a", "old_state": None, "new_state": un})
