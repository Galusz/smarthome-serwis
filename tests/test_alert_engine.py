"""Alert engine and rules (SPEC 3.8): grace, baseline, debounce, dedup, root cause, priorities."""

from __future__ import annotations

import zlib

import pytest

from custom_components.smarthome_serwis import const as C
from custom_components.smarthome_serwis.alerts import grouping, rules
from custom_components.smarthome_serwis.alerts.engine import AlertEngine, new_state
from custom_components.smarthome_serwis.alerts.rules import CareProfile, Condition
from custom_components.smarthome_serwis.collector import Collected
from custom_components.smarthome_serwis.protocol.encoding import canonical_json

MIN = 60_000
H = 3_600_000
DAY = 86_400_000
T0 = 1_764_489_600_000
GRACE = T0 + 10 * MIN


def warn(obj="tuya", t="entry_failed", rank=1, domain=None):
    return Condition(t, obj, C.SEV_WARN, C.PUSH_NORMAL, rank, {"st": "setup_error"}, domain=domain or obj)


def crit(obj="zha", t="coordinator_lost"):
    return Condition(t, obj, C.SEV_CRIT, C.PUSH_HIGH, 1, {"since": T0}, domain=obj)


def info_dev(dev_id, domain="zha"):
    return Condition("dev_unavailable", dev_id, C.SEV_INFO, C.PUSH_NONE, 1, {"since": T0, "d": domain}, domain=domain)


def conds(*cs):
    return {c.key: c for c in cs}


def baselined_engine(now=GRACE + MIN, existing=()):
    e = AlertEngine()
    e.evaluate(conds(*existing), now, GRACE, full=False)
    assert e.state["baseline_done"]
    return e


# --- grace -----------------------------------------------------------------------------------


def test_grace_blocks_everything_but_disk_critical():
    e = AlertEngine()
    disk = Condition("disk_full", "disk", C.SEV_CRIT, C.PUSH_HIGH, 2, {"pct": 98})
    e.evaluate(conds(warn(), crit(), disk), T0 + MIN, GRACE, full=False)
    assert e.open_keys == ["disk_full:disk"]
    out = e.flush(T0 + MIN)
    assert out is not None and out.push == C.PUSH_HIGH and [i["t"] for i in out.payload["it"]] == ["disk_full"]
    assert not e.state["baseline_done"]


def test_grace_does_not_resolve():
    e = baselined_engine()
    e.evaluate(conds(warn()), GRACE + 2 * MIN, GRACE, full=False)
    e.flush(GRACE + 10 * MIN)
    # HA restarts: new grace window; integration not loaded yet -> condition missing
    e.evaluate({}, GRACE + H, GRACE + H + 10 * MIN, full=False)
    assert e.open_keys == ["entry_failed:tuya"] and e.flush(GRACE + 2 * H, force=True) is None


# --- baseline --------------------------------------------------------------------------------


def test_baseline_accepts_current_state_without_alerts():
    e = baselined_engine(existing=[warn(), info_dev("aaa")])
    assert e.baseline_keys == ["dev_unavailable:aaa", "entry_failed:tuya"]
    assert not e.has_pending
    e.evaluate(conds(warn(), info_dev("aaa")), GRACE + 10 * MIN, GRACE, full=False)
    assert e.flush(GRACE + H, force=True) is None


def test_baseline_problem_returns_after_fix_alerts():
    e = baselined_engine(existing=[warn()])
    e.evaluate({}, GRACE + 10 * MIN, GRACE, full=False)
    assert e.baseline_keys == []
    e.evaluate(conds(warn()), GRACE + 20 * MIN, GRACE, full=False)
    out = e.flush(GRACE + 30 * MIN)
    assert out and out.payload["it"][0]["key"] == "tuya"


def test_baseline_worsening_alerts():
    stale7 = Condition("backup_stale", "backup", C.SEV_WARN, C.PUSH_NORMAL, 1, {"days": 8})
    e = baselined_engine(existing=[stale7])
    e.evaluate(conds(stale7), GRACE + DAY, GRACE, full=False)
    assert not e.has_pending
    stale14 = Condition("backup_stale", "backup", C.SEV_WARN, C.PUSH_NORMAL, 2, {"days": 15})
    e.evaluate(conds(stale14), GRACE + 8 * DAY, GRACE, full=False)
    out = e.flush(GRACE + 8 * DAY + 3 * MIN)
    assert out and out.payload["it"][0]["p"]["days"] == 15
    disk90 = Condition("disk_full", "disk", C.SEV_WARN, C.PUSH_NORMAL, 1, {"pct": 91})
    disk97 = Condition("disk_full", "disk", C.SEV_CRIT, C.PUSH_HIGH, 2, {"pct": 97.5})
    e2 = baselined_engine(existing=[disk90])
    e2.evaluate(conds(disk97), GRACE + H, GRACE, full=False)
    out = e2.flush(GRACE + H)
    assert out and out.push == C.PUSH_HIGH


def test_accept_current_rebaselines():
    e = baselined_engine()
    e.accept_current(conds(warn()))
    e.evaluate(conds(warn()), GRACE + H, GRACE, full=False)
    assert not e.has_pending


# --- debounce / grouping ------------------------------------------------------------------------


def test_debounce_groups_non_critical():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(warn("tuya"), warn("shelly")), now, GRACE, full=False)
    assert e.next_due() == now + 120_000
    assert e.flush(now + 119_000) is None
    e.evaluate(conds(warn("tuya"), warn("shelly"), warn("hue")), now + 60_000, GRACE, full=False)
    out = e.flush(now + 120_000)
    assert out and sorted(i["key"] for i in out.payload["it"]) == ["hue", "shelly", "tuya"]
    assert out.push == C.PUSH_NORMAL


def test_critical_sent_immediately_with_pending():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(warn()), now, GRACE, full=False)
    e.evaluate(conds(warn(), crit()), now + 10_000, GRACE, full=False)
    out = e.flush(now + 10_000)
    assert out and out.push == C.PUSH_HIGH
    assert [i["t"] for i in out.payload["it"]] == ["coordinator_lost", "entry_failed"]


def test_more_than_five_items():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(*[warn(f"d{i}") for i in range(8)]), now, GRACE, full=False)
    out = e.flush(now + 120_000)
    assert len(out.payload["it"]) == 5 and out.payload["more"] == 3
    assert len(zlib.compress(canonical_json(out.payload), 6)) <= 508


# --- dedup ------------------------------------------------------------------------------------


def test_dedup_flapping_within_hour_is_silent():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(warn()), now, GRACE, full=False)
    assert e.flush(now + 120_000)
    e.evaluate({}, now + 10 * MIN, GRACE, full=False)  # resolved
    out = e.flush(now + 13 * MIN)
    assert out and out.payload["it"][0]["st"] == "resolved" and out.push == C.PUSH_NONE
    e.evaluate(conds(warn()), now + 20 * MIN, GRACE, full=False)  # back after 10 min -> silent
    assert e.open_keys == ["entry_failed:tuya"] and e.flush(now + H, force=True) is None
    e.evaluate({}, now + 30 * MIN, GRACE, full=False)  # resolves silently (never re-sent)
    assert e.flush(now + H, force=True) is None
    e.evaluate(conds(warn()), now + 30 * MIN + H, GRACE, full=False)  # back >= 1 h after resolve
    assert e.flush(now + 3 * H)


def test_same_key_once_per_6h():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(warn()), now, GRACE, full=False)
    e.flush(now + 2 * MIN)
    # silent reopen within 6h without a resolution in between can only happen after state loss
    e.state["open"].clear()
    e.evaluate(conds(warn()), now + 3 * H, GRACE, full=False)
    assert e.flush(now + 4 * H, force=True) is None
    e.state["open"].clear()
    e.evaluate(conds(warn()), now + 7 * H, GRACE, full=False)
    assert e.flush(now + 8 * H)


def test_restart_does_not_resend_open_alerts():
    state = new_state()
    e = AlertEngine(state)
    e.evaluate({}, GRACE + MIN, GRACE, full=False)
    e.evaluate(conds(crit()), GRACE + H, GRACE, full=False)
    assert e.flush(GRACE + H)
    e2 = AlertEngine(state)  # same persisted dict after a restart
    e2.evaluate(conds(crit()), GRACE + 2 * H, GRACE + H + 20 * MIN, full=False)
    e2.evaluate(conds(crit()), GRACE + 3 * H, GRACE + H + 20 * MIN, full=False)
    assert e2.flush(GRACE + 4 * H, force=True) is None


# --- root cause ---------------------------------------------------------------------------------


def test_coordinator_suppresses_its_devices():
    e = baselined_engine()
    now = GRACE + H
    devices = [info_dev(f"dev{i}") for i in range(27)] + [info_dev("shelly1", "shelly")]
    e.evaluate(conds(crit(), *devices), now, GRACE, full=False, unavailable_by_domain={"zha": 27, "shelly": 1})
    out = e.flush(now)
    items = out.payload["it"]
    assert items[0]["t"] == "coordinator_lost"
    agg = next(i for i in items if i["key"] == "zha:*")
    assert agg["p"] == {"n": 27} and agg["sup"] == "coordinator_lost:zha"
    assert not any(k.startswith("dev_unavailable:dev") for k in e.open_keys)
    assert "dev_unavailable:shelly1" in e.open_keys
    assert out.payload["grp"] == grouping.group_id([{"t": "coordinator_lost", "key": "zha"}])


def test_entry_failed_suppresses_devices():
    e = baselined_engine()
    e.evaluate(conds(warn("tuya"), info_dev("t1", "tuya")), GRACE + H, GRACE, full=False)
    assert e.open_keys == ["entry_failed:tuya"]


def test_resolved_critical_pushes_normal():
    e = baselined_engine()
    now = GRACE + H
    e.evaluate(conds(crit()), now, GRACE, full=False)
    e.flush(now)
    e.evaluate({}, now + H, GRACE, full=False)
    out = e.flush(now + H + 2 * MIN)
    assert out.payload["it"][0] == {"t": "coordinator_lost", "sev": "crit", "key": "zha", "st": "resolved"}
    assert out.push == C.PUSH_NORMAL


def test_client_report_immediate():
    e = baselined_engine()
    e.client_report(rules.client_report("Rolety  nie\nzjeżdżają", "button", CareProfile()), GRACE + H)
    out = e.flush(GRACE + H)
    assert out.payload["it"][0]["p"] == {"msg": "Rolety nie zjeżdżają", "src": "button"}
    assert out.push == C.PUSH_NORMAL and e.open_keys == []


def test_full_level_adds_names():
    cond = Condition("dev_unavailable", "abc", C.SEV_WARN, C.PUSH_NORMAL, 1, {"since": T0}, name="Czujnik zalania kuchnia")
    e2 = baselined_engine()
    e2.evaluate(conds(cond), GRACE + H, GRACE, full=True)
    assert e2.flush(GRACE + 2 * H).payload["it"][0]["p"]["name"] == "Czujnik zalania kuchnia"
    e3 = baselined_engine()
    e3.evaluate(conds(cond), GRACE + H, GRACE, full=False)
    assert "name" not in e3.flush(GRACE + 2 * H).payload["it"][0]["p"]


# --- rules with a care card ---------------------------------------------------------------------


def _collected(**kw) -> Collected:
    c = Collected(now=T0 + 30 * DAY)
    c.src = {"backup": "ok", "logs": "ok", "supervisor": "ok"}
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def test_rule_thresholds_and_priorities():
    now = T0 + 30 * DAY
    c = _collected(
        coords=[{"d": "zha", "st": "lost", "since": now - 11 * MIN}, {"d": "zwave_js", "st": "lost", "since": now - 9 * MIN}],
        res={"disk_pct": 91.0, "disk_free_gb": 20, "mem_pct": 95, "db_mb": 4000},
        entries=[{"d": "tuya", "st": "setup_error", "since": now - 31 * MIN},
                 {"d": "hue", "st": "setup_retry", "since": now - 59 * MIN},
                 {"d": "nest", "st": "setup_retry", "since": now - 61 * MIN}],
        backup={"ok": now - 8 * DAY, "streak": 0},
        devices={"n": 3, "by": {}, "un": [{"id": "crit1", "d": "zha", "since": now - 31 * MIN, "_name": "Zalanie"},
                                           {"id": "norm1", "d": "zha", "since": now - 31 * MIN},
                                           {"id": "norm2", "d": "zha", "since": now - 121 * MIN}]},
        batteries=[{"id": "crit1", "d": "zha", "pct": 8}, {"id": "b2", "d": "zha", "pct": 15},
                   {"id": "b3", "d": "zha", "pct": None, "low": True}],
        repairs=[{"d": "zha", "key": "x", "sev": "critical"}, {"d": "hue", "key": "y", "sev": "error"}],
        logs={"tuya": {"e1": 60, "e24": 100, "w24": 0}, "hue": {"e1": 60, "e24": 1200, "w24": 0}},
        sup={"unhealthy": ["docker"], "unsupported": []},
        certs=[{"days": 10, "_host": "example.com"}, {"days": 30}],
    )
    care = CareProfile("basic", frozenset({"crit1"}), False)
    out = rules.evaluate(c, care, ram_since=now - 31 * MIN, now_ms=now)
    assert set(out) == {
        "coordinator_lost:zha", "disk_full:disk", "entry_failed:tuya", "entry_failed:nest", "backup_stale:backup",
        "dev_unavailable:crit1", "dev_unavailable:norm2", "battery_low:crit1", "battery_low:b3",
        "repair_new:zha.x", "repair_new:hue.y", "log_spike:tuya", "supervisor_unhealthy:supervisor",
        f"cert_expiry:{__import__('hashlib').sha256(b'example.com').hexdigest()[:8]}", "ram_high:ram", "db_large:db",
    }
    assert (out["dev_unavailable:crit1"].sev, out["dev_unavailable:crit1"].push) == (C.SEV_WARN, C.PUSH_NORMAL)
    assert (out["dev_unavailable:norm2"].sev, out["dev_unavailable:norm2"].push) == (C.SEV_INFO, C.PUSH_NONE)
    assert (out["battery_low:crit1"].sev, out["battery_low:b3"].sev) == (C.SEV_WARN, C.SEV_INFO)
    assert out["repair_new:zha.x"].sev == C.SEV_WARN and out["repair_new:hue.y"].sev == C.SEV_INFO
    assert out["disk_full:disk"].sev == C.SEV_WARN
    premium = rules.evaluate(c, CareProfile("premium", frozenset({"crit1"}), False), None, now)
    assert (premium["dev_unavailable:crit1"].sev, premium["dev_unavailable:crit1"].push) == (C.SEV_CRIT, C.PUSH_HIGH)
    assert "ram_high:ram" not in premium
    external = rules.evaluate(c, CareProfile("basic", frozenset(), True), None, now)
    assert "backup_stale:backup" not in external
    assert rules.client_report("x", "button", CareProfile("premium")).push == C.PUSH_HIGH


@pytest.mark.parametrize(("pct", "free", "sev"), [(97.0, 50, C.SEV_CRIT), (50, 0.9, C.SEV_CRIT), (90, 50, C.SEV_WARN), (89.9, 50, None)])
def test_disk_rule(pct, free, sev):
    out = rules.evaluate(_collected(res={"disk_pct": pct, "disk_free_gb": free}), CareProfile(), None, T0)
    assert (out["disk_full:disk"].sev if "disk_full:disk" in out else None) == sev


def test_backup_rule_skipped_without_source_and_streak():
    now = T0 + 30 * DAY
    c = _collected(backup={"ok": now - DAY, "streak": 2})
    assert "backup_stale:backup" in rules.evaluate(c, CareProfile(), None, now)
    c.src["backup"] = "unavailable"
    assert rules.evaluate(c, CareProfile(), None, now) == {}
    c = _collected(backup={"ok": now - 7 * DAY + MIN, "streak": 0})
    assert rules.evaluate(c, CareProfile(), None, now) == {}
