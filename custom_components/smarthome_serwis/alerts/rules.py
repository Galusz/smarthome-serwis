"""Alert rule table (SPEC 3.8). Pure functions over :class:`Collected` data."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .. import const as C

DAY_MS = 86_400_000


@dataclass(frozen=True)
class CareProfile:
    """What the agent needs from the care card for priorities."""

    care: str = "basic"  # none | basic | premium
    crit_dev: frozenset[str] = frozenset()
    backup_external: bool = False

    @property
    def premium(self) -> bool:
        return self.care == "premium"


@dataclass
class Condition:
    t: str
    obj: str
    sev: str
    push: str
    rank: int = 1
    p: dict[str, Any] = field(default_factory=dict)
    name: str | None = None  # Full level only -> p.name
    domain: str | None = None  # integration, for root-cause suppression
    event: bool = False  # one-shot (ha_restarted, client_report): never "open"

    @property
    def key(self) -> str:
        return f"{self.t}:{self.obj}"


ROOT_CAUSE_TYPES = ("coordinator_lost", "entry_failed")


def _add(out: dict[str, Condition], cond: Condition) -> None:
    prev = out.get(cond.key)
    if prev is None or cond.rank > prev.rank:
        out[cond.key] = cond


def evaluate(collected: Any, care: CareProfile, ram_since: int | None, now_ms: int) -> dict[str, Condition]:
    """Return the active conditions keyed by ``type:object``."""
    c = collected
    src = c.src
    out: dict[str, Condition] = {}

    for coord in c.coords:
        if coord["st"] == "lost" and coord.get("since") is not None and now_ms - coord["since"] > C.COORDINATOR_LOST_S * 1000:
            _add(out, Condition("coordinator_lost", coord["d"], C.SEV_CRIT, C.PUSH_HIGH, 1,
                                {"since": coord["since"]}, domain=coord["d"]))

    res = c.res or {}
    pct, free = res.get("disk_pct"), res.get("disk_free_gb")
    if pct is not None:
        p = {"pct": pct, "gb": free}
        if pct >= C.DISK_CRIT_PCT or (free is not None and free < C.DISK_CRIT_FREE_GB):
            _add(out, Condition("disk_full", "disk", C.SEV_CRIT, C.PUSH_HIGH, 2, p))
        elif pct >= C.DISK_WARN_PCT:
            _add(out, Condition("disk_full", "disk", C.SEV_WARN, C.PUSH_NORMAL, 1, p))

    failing: dict[str, dict] = {}
    for e in c.entries:
        age = now_ms - (e.get("since") or now_ms)
        limit = C.ENTRY_RETRY_S if e["st"] == "setup_retry" else C.ENTRY_ERROR_S
        if age > limit * 1000:
            cur = failing.get(e["d"])
            if cur is None or e["since"] < cur["since"]:
                failing[e["d"]] = e
    for domain, e in failing.items():
        _add(out, Condition("entry_failed", domain, C.SEV_WARN, C.PUSH_NORMAL, 1,
                            {"st": e["st"], "since": e["since"]}, domain=domain))

    bk = c.backup
    if src.get("backup") == C.SRC_OK and bk is not None and not care.backup_external:
        days = None if bk.get("ok") is None else int((now_ms - bk["ok"]) // DAY_MS)
        stale = bk.get("ok") is None or now_ms - bk["ok"] > C.BACKUP_STALE_DAYS * DAY_MS
        streak = int(bk.get("streak") or 0)
        if stale or streak >= C.BACKUP_FAIL_STREAK:
            # rank grows with age (7 -> 14 days...) so a worse state re-alerts past the baseline
            rank = 99 if days is None else max(1, days // C.BACKUP_STALE_DAYS)
            rank = max(rank, streak // C.BACKUP_FAIL_STREAK)
            _add(out, Condition("backup_stale", "backup", C.SEV_WARN, C.PUSH_NORMAL, rank, {"days": days, "n": streak}))

    for dev in c.devices.get("un", []):
        crit = dev["id"] in care.crit_dev
        limit = C.DEV_UNAVAILABLE_CRIT_S if crit else C.DEV_UNAVAILABLE_S
        if now_ms - dev["since"] <= limit * 1000:
            continue
        if crit:
            sev, push = (C.SEV_CRIT, C.PUSH_HIGH) if care.premium else (C.SEV_WARN, C.PUSH_NORMAL)
        else:
            sev, push = C.SEV_INFO, C.PUSH_NONE
        _add(out, Condition("dev_unavailable", dev["id"], sev, push, 1, {"since": dev["since"], "d": dev["d"]},
                            name=dev.get("_name"), domain=dev["d"]))

    for bat in c.batteries:
        if not (bat.get("low") or (bat.get("pct") is not None and bat["pct"] < C.BATTERY_LOW_PCT)):
            continue
        crit = bat["id"] in care.crit_dev
        sev, push = (C.SEV_WARN, C.PUSH_NORMAL) if crit else (C.SEV_INFO, C.PUSH_NONE)
        _add(out, Condition("battery_low", bat["id"], sev, push, 1, {"pct": bat.get("pct")}, name=bat.get("_name"),
                            domain=bat["d"]))

    for rep in c.repairs:
        if rep["sev"] not in ("critical", "error", "warning"):
            continue
        sev = C.SEV_WARN if rep["sev"] == "critical" else C.SEV_INFO
        rank = {"warning": 1, "error": 2, "critical": 3}[rep["sev"]]
        _add(out, Condition("repair_new", f"{rep['d']}.{rep['key']}"[:60], sev, C.PUSH_NONE, rank,
                            {"d": rep["d"], "sev": rep["sev"]}))

    if src.get("logs") == C.SRC_OK:
        for domain, s in c.logs.items():
            avg = s["e24"] / 24
            if s["e1"] > C.LOG_SPIKE_MIN and s["e1"] > C.LOG_SPIKE_FACTOR * avg:
                _add(out, Condition("log_spike", domain, C.SEV_INFO, C.PUSH_NONE, 1, {"n": s["e1"], "m": round(avg)}))
            # NB: the 10x rule compares with the 24 h hourly average *including* this hour.

    if c.sup and c.sup.get("unhealthy"):
        _add(out, Condition("supervisor_unhealthy", "supervisor", C.SEV_WARN, C.PUSH_NONE, 1,
                            {"r": list(c.sup["unhealthy"])[:3]}))

    for i, cert in enumerate(c.certs):
        if cert["days"] < C.CERT_EXPIRY_DAYS:
            host = cert.get("_host")
            obj = hashlib.sha256(host.encode()).hexdigest()[:8] if host else str(i)
            _add(out, Condition("cert_expiry", obj, C.SEV_INFO, C.PUSH_NONE, 1, {"days": cert["days"]}, name=host))

    if ram_since is not None and now_ms - ram_since >= C.RAM_HIGH_S * 1000:
        _add(out, Condition("ram_high", "ram", C.SEV_INFO, C.PUSH_NONE, 1, {"pct": res.get("mem_pct")}))

    if res.get("db_mb") is not None and res["db_mb"] > C.DB_LARGE_MB:
        _add(out, Condition("db_large", "db", C.SEV_INFO, C.PUSH_NONE, 1, {"mb": res["db_mb"]}))

    return out


def client_report(msg: str, source: str, care: CareProfile) -> Condition:
    sev, push = (C.SEV_CRIT, C.PUSH_HIGH) if care.premium else (C.SEV_WARN, C.PUSH_NORMAL)
    text = " ".join(msg.split())[: C.CLIENT_REPORT_MAX]
    return Condition("client_report", "client", sev, push, 1, {"msg": text, "src": source}, event=True)


def ha_restarted(uptime_s: int) -> Condition:
    return Condition("ha_restarted", "ha", C.SEV_INFO, C.PUSH_NONE, 1, {"uptime_s": uptime_s}, event=True)
