"""Collectors on synthetic states, repairs, registries (SPEC 3.4, 3.14)."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.util import dt as dt_util

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.collector import CollectContext, collect
from custom_components.smarthome_serwis.collector.backup import collect_backup
from custom_components.smarthome_serwis.collector.coordinators import collect_coordinators
from custom_components.smarthome_serwis.collector.devices import collect_devices, short_id
from custom_components.smarthome_serwis.collector.entries import collect_entries
from custom_components.smarthome_serwis.collector.repairs import collect_repairs
from custom_components.smarthome_serwis.collector.tracker import SinceTracker
from custom_components.smarthome_serwis.collector.updates import collect_updates
from custom_components.smarthome_serwis.loghandler import LogStats
from custom_components.smarthome_serwis.adapters import container
from tests.helpers import add_device, add_entity, add_entry


@pytest.fixture(autouse=True)
async def _reset_entry_states(hass):
    """Mocked LOADED/RETRY entries of real domains must not be unloaded (imports) at teardown."""
    yield
    for entry in hass.config_entries.async_entries():
        if entry.domain != C.DOMAIN:
            entry.mock_state(hass, ConfigEntryState.NOT_LOADED)


def now_ms() -> int:
    return int(dt_util.utcnow().timestamp() * 1000)


async def test_updates_kinds_models_and_titles(hass):
    hassio = add_entry(hass, "hassio")
    shelly = add_entry(hass, "shelly")
    dev = add_device(hass, shelly, "s1", manufacturer="Shelly", model="S3SW-002P16EU")
    base = {"installed_version": "1", "latest_version": "2", "skipped_version": None, "in_progress": False}
    add_entity(hass, hassio, "update", "home_assistant_core_version_latest", "on",
               {**base, "title": "Home Assistant Core", "supported_features": 8}, platform="hassio")
    add_entity(hass, hassio, "update", "home_assistant_os_version_latest", "on", base, platform="hassio")
    add_entity(hass, hassio, "update", "core_mosquitto_version_latest", "on", base, platform="hassio")
    add_entity(hass, shelly, "update", "fw1", "on", {**base, "title": "Firmware for admin@x.pl"}, device=dev)
    add_entity(hass, shelly, "update", "fw2", "off", {**base, "latest_version": "1"}, device=dev)
    add_entity(hass, shelly, "update", "fw3", "unavailable", base, device=dev)
    add_entity(hass, shelly, "update", "fw4", "on", base, device=dev, disabled_by=er.RegistryEntryDisabler.USER)
    hass.states.async_set("update.orphan", "on", base)  # no registry entry
    out = collect_updates(hass)
    kinds = sorted(u["k"] for u in out)
    assert kinds == ["addon", "core", "firmware", "os", "other"]
    core = next(u for u in out if u["k"] == "core")
    assert core["bk"] is True and core["plat"] == "hassio"
    fw = next(u for u in out if u["k"] == "firmware")
    assert fw["model"] == "S3SW-002P16EU" and fw["_title"] == "Firmware for <email>"


async def test_repairs(hass):
    ir.async_create_issue(hass, "zha", "wrong_fw", is_fixable=False, severity=ir.IssueSeverity.WARNING,
                          translation_key="wrong_silabs_firmware_installed")
    ir.async_create_issue(hass, C.DOMAIN, "relay_unreachable", is_fixable=False, severity=ir.IssueSeverity.WARNING,
                          translation_key="relay_unreachable")
    out = collect_repairs(hass)
    assert len(out) == 1
    assert out[0]["d"] == "zha" and out[0]["key"] == "wrong_silabs_firmware_installed" and out[0]["sev"] == "warning"
    assert out[0]["_id"] == "wrong_fw"


async def test_entries_in_error_track_since(hass, freezer):
    bad = add_entry(hass, "tuya", title="jan@example.com")
    bad.mock_state(hass, ConfigEntryState.SETUP_RETRY)
    ok = add_entry(hass, "hue")
    ok.mock_state(hass, ConfigEntryState.LOADED)
    tracker = SinceTracker()
    t0 = now_ms()
    out = collect_entries(hass, tracker, t0)
    assert out == [{"d": "tuya", "st": "setup_retry", "since": t0, "_title": "<email>", "_eid": bad.entry_id}]
    freezer.tick(timedelta(minutes=5))
    assert collect_entries(hass, tracker, now_ms())[0]["since"] == t0
    bad.mock_state(hass, ConfigEntryState.LOADED)
    assert collect_entries(hass, tracker, now_ms()) == []
    assert not tracker.data


async def test_devices_unavailable_batteries_and_registry_lookup(hass, freezer):
    zha = add_entry(hass, "zha")
    d1 = add_device(hass, zha, "leak", name="Czujnik kuchnia")
    d2 = add_device(hass, zha, "remote", manufacturer="IKEA of Sweden", model="TRADFRI remote control")
    d3 = add_device(hass, zha, "gone", disabled_by=None)
    e1 = add_entity(hass, zha, "binary_sensor", "leak_water", "unavailable", {"device_class": "moisture"}, device=d1)
    add_entity(hass, zha, "sensor", "leak_batt", "unavailable", {"device_class": "battery", "unit_of_measurement": "%"}, device=d1)
    add_entity(hass, zha, "sensor", "remote_batt", "8", {"device_class": "battery", "unit_of_measurement": "%"}, device=d2)
    add_entity(hass, zha, "binary_sensor", "gone_low", "on", {"device_class": "battery"}, device=d3)
    # renamed entity_id is still found through the registry
    er.async_get(hass).async_update_entity(e1, new_entity_id="binary_sensor.zalanie_kuchnia")
    hass.states.async_remove(e1)
    hass.states.async_set("binary_sensor.zalanie_kuchnia", "unavailable", {"device_class": "moisture"})
    sec, bats, rows = collect_devices(hass, now_ms())
    assert sec["n"] == 3 and sec["by"] == {"zha": 3} and sec["un"] == []  # not yet 30 min
    freezer.tick(timedelta(minutes=31))
    sec, bats, rows = collect_devices(hass, now_ms())
    assert [u["id"] for u in sec["un"]] == [short_id(d1.id)]
    assert sec["un"][0]["bat"] is True and sec["un"][0]["_name"] == "Czujnik kuchnia"
    assert {b["id"]: (b["pct"], b.get("low")) for b in bats} == {short_id(d2.id): (8, None), short_id(d3.id): (None, True)}
    assert len(short_id(d1.id)) == 12 and len(sec["inv"]) == 3


async def test_coordinators(hass, freezer):
    zha = add_entry(hass, "zha")
    zha.mock_state(hass, ConfigEntryState.SETUP_RETRY)
    tracker = SinceTracker()
    sec = {"by": {"zha": 10}, "un": []}
    out, src = collect_coordinators(hass, tracker, now_ms(), sec)
    assert out[0]["d"] == "zha" and out[0]["st"] == "lost" and src["zwave"] == "unavailable" and src["z2m"] == "unavailable"
    zha.mock_state(hass, ConfigEntryState.LOADED)
    sec = {"by": {"zha": 10}, "un": [{"d": "zha"}] * 9}
    out, _ = collect_coordinators(hass, tracker, now_ms(), sec)
    assert out[0]["st"] == "lost"  # > 80 % of devices unavailable
    sec = {"by": {"zha": 10}, "un": [{"d": "zha"}] * 2}
    out, _ = collect_coordinators(hass, tracker, now_ms(), sec)
    assert out[0]["st"] == "ok"
    mqtt = add_entry(hass, "mqtt")
    add_entity(hass, mqtt, "binary_sensor", "bridge_0x00124b_connection_state_zigbee2mqtt", "off", platform="mqtt")
    out, src = collect_coordinators(hass, tracker, now_ms(), sec)
    assert src["z2m"] == "ok" and {"d": "mqtt", "st": "lost"}.items() <= next(o for o in out if o["d"] == "mqtt").items()


async def test_backup_entities_streak_and_sources(hass, freezer):
    mem: dict = {}
    status, _ = await collect_backup(hass, mem, now_ms())
    assert status is None and _ == "unavailable"
    bk = add_entry(hass, "backup")
    t = dt_util.utcnow()
    ok_id = add_entity(hass, bk, "sensor", "last_successful_automatic_backup", (t - timedelta(days=2)).isoformat(),
                       platform="backup", translation_key="last_successful_automatic_backup")
    try_id = add_entity(hass, bk, "sensor", "last_attempted_automatic_backup", (t - timedelta(days=2)).isoformat(),
                        platform="backup", translation_key="last_attempted_automatic_backup")
    add_entity(hass, bk, "sensor", "next_scheduled_automatic_backup", (t + timedelta(days=1)).isoformat(),
               platform="backup", translation_key="next_scheduled_automatic_backup")
    data, src = await collect_backup(hass, mem, now_ms())
    assert src == "ok" and data["try_ok"] is True and data["streak"] == 0 and data["from"] == "entities" and data["n30"] == 1
    hass.states.async_set(try_id, (t - timedelta(days=1)).isoformat())
    data, _ = await collect_backup(hass, mem, now_ms())
    assert data["try_ok"] is False and data["streak"] == 1
    data, _ = await collect_backup(hass, mem, now_ms())
    assert data["streak"] == 1  # same failed attempt is not counted twice
    hass.states.async_set(try_id, t.isoformat())
    data, _ = await collect_backup(hass, mem, now_ms())
    assert data["streak"] == 2
    hass.states.async_set(ok_id, (t + timedelta(seconds=1)).isoformat())
    data, _ = await collect_backup(hass, mem, now_ms())
    assert data["streak"] == 0 and data["try_ok"] is True and data["n30"] == 2
    for eid in (ok_id, try_id):
        er.async_get(hass).async_update_entity(eid, disabled_by=er.RegistryEntryDisabler.USER)
    data, src = await collect_backup(hass, {}, now_ms())
    assert src == "ok"  # next_scheduled still enabled
    er.async_get(hass).async_update_entity("sensor.backup_next_scheduled_automatic_backup", disabled_by=er.RegistryEntryDisabler.USER)


async def test_backup_from_supervisor_offsite(hass):
    sup = [{"date": now_ms() - 3_600_000, "locations": {None, "nas_mount"}}, {"date": now_ms() - 40 * 86_400_000, "locations": {None}}]
    with patch("custom_components.smarthome_serwis.adapters.supervisor.is_supervised", return_value=True), patch(
        "custom_components.smarthome_serwis.adapters.supervisor.backups", return_value=sup
    ):
        data, src = await collect_backup(hass, {}, now_ms())
    assert src == "ok" and data["from"] == "supervisor" and data["off"] == "yes" and data["n30"] == 1


def test_container_memory(tmp_path):
    mx, cur, mi = tmp_path / "max", tmp_path / "cur", tmp_path / "meminfo"
    mx.write_text("1000\n")
    cur.write_text("250\n")
    assert container.memory_percent(str(mx), str(cur), str(mi)) == 25.0
    mx.write_text("max\n")
    mi.write_text("MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 400 kB\n")
    assert container.memory_percent(str(mx), str(cur), str(mi)) == 60.0
    assert container.memory_percent(str(tmp_path / "x"), str(tmp_path / "y"), str(tmp_path / "z")) is None


async def test_full_collect_without_supervisor(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    (tmp_path / "home-assistant_v2.db").write_bytes(b"\0" * 2 * 1024 * 1024)
    ctx = CollectContext(SinceTracker(), LogStats(), {})
    with patch("custom_components.smarthome_serwis.adapters.container.memory_percent", return_value=42.0):
        c = await collect(hass, ctx, now_ms(), full_level=False, share_url=False)
    assert c.src["supervisor"] == "unavailable" and c.src["recorder"] == "ok" and c.src["backup"] == "unavailable"
    assert c.res["db_mb"] == 2 and c.res["mem_pct"] == 42 and 0 <= c.res["disk_pct"] <= 100
    assert c.system["ver"] and c.system["type"] in ("core", "container") and c.url is None


async def test_collector_error_marks_source(hass):
    ctx = CollectContext(SinceTracker(), LogStats(), {})
    with patch("custom_components.smarthome_serwis.collector.collect_backup", side_effect=RuntimeError("boom")):
        c = await collect(hass, ctx, now_ms(), full_level=False, share_url=True)
    assert c.src["backup"] == "error"
    assert c.url == hass.config.external_url
