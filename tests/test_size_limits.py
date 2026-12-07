"""Size limits (SPEC 3.9, 3.14): alerts <= 2048 B with 10 recipients, 3000-device snapshot <= 256 KiB."""

from __future__ import annotations

import os

import pytest

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.alerts import grouping, rules
from custom_components.smarthome_serwis.alerts.rules import CareProfile, Condition
from custom_components.smarthome_serwis.collector import Collected
from custom_components.smarthome_serwis.protocol import container as Cn
from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.snapshot import build_snapshot

T = 1_764_491_234_000
NAME = "Ż" * 40  # 2 bytes per char in UTF-8, worst case for names


def _recipients(n=10):
    out = []
    for _ in range(n):
        sseed, spub = K.ed25519_generate()
        out.append(Cn.Recipient(K.dev_id_from_sign_pub(spub), K.x25519_generate()[1]))
    return out


def _seal(kind, payload, recips):
    seed = os.urandom(32)
    return Cn.seal(kind, payload, sid="a" + "Z" * 16, sign_seed=seed, epoch="f" * 16, counter=2**40, ts=T,
                   recipients=recips, dlv=999999).envelope


MAX_ITEMS = {
    "coordinator_lost": {"since": T},
    "disk_full": {"pct": 99.9, "gb": 0.1},
    "entry_failed": {"st": "migration_error", "since": T},
    "backup_stale": {"days": 9999, "n": 999},
    "dev_unavailable": {"since": T, "d": "zwave_js"},
    "battery_low": {"pct": 1},
    "repair_new": {"d": "homeassistant_hardware", "sev": "critical"},
    "log_spike": {"n": 999999, "m": 99999},
    "supervisor_unhealthy": {"r": ["privileged", "supervisor", "untrusted"]},
    "cert_expiry": {"days": -999},
    "ram_high": {"pct": 100},
    "db_large": {"mb": 999999},
    "ha_restarted": {"uptime_s": 599},
}


@pytest.mark.parametrize("t", sorted(MAX_ITEMS))
def test_each_alert_type_fits_fcm(t):
    recips = _recipients(10)
    items = []
    for i in range(C.ALERT_MAX_ITEMS + 3):
        cond = Condition(t, f"{os.urandom(6).hex()}"[:12] if i else "x" * 60, C.SEV_CRIT, C.PUSH_HIGH, 1,
                         dict(MAX_ITEMS[t]), name=NAME)
        items.append(grouping.item_from(cond, "open", full=True))
    payload, push, included = grouping.pack(items, T)
    env = _seal(Cn.KIND_ALERT, payload, recips)
    assert len(env) <= 2048, (t, len(env), len(included))
    assert payload["more"] == len(items) - len(included)


def test_client_report_200_chars_fits():
    cond = rules.client_report("Ą" * 200, "button", CareProfile("premium"))
    payload, _, _ = grouping.pack([grouping.item_from(cond, "open", full=True)], T)
    assert len(_seal(Cn.KIND_ALERT, payload, _recipients(10))) <= 2048


def test_fcm_data_message_under_4096():
    env = b"\xff" * 2048
    from custom_components.smarthome_serwis.protocol.encoding import b64e

    data = {"v": "1", "t": "alert", "a": "a" + "Z" * 16, "m": "m" + "f" * 16, "e": b64e(env)}
    assert len(str(data).encode()) < 4096


def test_snapshot_3000_devices_fits():
    c = Collected(now=T)
    c.system = {"ver": "2026.11.3", "type": "haos", "py": "3.13.9", "os": "16.3", "sup": "2026.11.2", "tz": "Europe/Warsaw"}
    c.src = {"supervisor": "ok"}
    inv = []
    for i in range(3000):
        inv.append({"id": os.urandom(6).hex(), "d": ["zha", "shelly", "zwave_js", "hue", "tuya"][i % 5],
                    "mf": f"Manufacturer {i % 40}", "mo": f"Model-{i % 300}-X", "mid": f"MID{i % 300}",
                    "sw": f"1.{i % 10}.{i % 7}", "_name": f"Urządzenie {i} w pokoju", "_area": f"Pokój {i % 20}"})
    c.devices = {"n": 3000, "by": {"zha": 600}, "un": [dict(d, since=T, bat=True) for d in inv[:300]], "inv": inv}
    payload = build_snapshot(c, level=C.LEVEL_FULL, agent={"ver": "0.1.0"}, ha_started=T, baseline=[], open_keys=[],
                             mon={}, card_version=1, paused=False, with_inventory=True)
    env = _seal(Cn.KIND_SNAPSHOT, payload, _recipients(10))
    assert len(env) <= 256 * 1024
