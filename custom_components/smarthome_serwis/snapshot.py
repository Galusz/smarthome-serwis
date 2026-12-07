"""Snapshot payload (SPEC 3.5, 3.6): level filtering, content hash."""

from __future__ import annotations

import hashlib
from typing import Any

from . import const as C
from .protocol.encoding import canonical_json

# Internal field -> public field on the Full level. Everything else starting with "_" is dropped.
_FULL_ONLY = {"_title": "title", "_name": "name", "_area": "area", "_host": "host", "_id": "id"}


def _public(item: dict[str, Any], full: bool) -> dict[str, Any]:
    out = {}
    for key, value in item.items():
        if key.startswith("_"):
            if full and key in _FULL_ONLY and value not in (None, ""):
                out[_FULL_ONLY[key]] = value
            continue
        out[key] = value
    return out


def build_snapshot(
    collected: Any,
    *,
    level: str,
    agent: dict[str, Any],
    ha_started: int | None,
    baseline: list[str],
    open_keys: list[str],
    mon: dict[str, Any],
    card_version: int,
    paused: bool,
    with_inventory: bool,
) -> dict[str, Any]:
    full = level == C.LEVEL_FULL
    c = collected
    uptime = None if ha_started is None else max(0, (c.now - ha_started) // 1000)
    if paused:
        return {"v": C.SCHEMA_VERSION, "agent": agent, "ha": {"ver": c.system.get("ver")}, "paused": True}
    dev = {
        "n": c.devices.get("n", 0),
        "by": c.devices.get("by", {}),
        "un": [_public(d, full) for d in c.devices.get("un", [])],
    }
    if with_inventory:
        dev["inv"] = [_public(d, full) for d in c.devices.get("inv", [])]
    payload: dict[str, Any] = {
        "v": C.SCHEMA_VERSION,
        "lvl": level,
        "agent": agent,
        "ha": {**c.system, "started": ha_started, "uptime_s": uptime},
        "src": dict(sorted(c.src.items())),
        "upd": [_public(u, full) for u in c.updates],
        "rep": [_public(r, full) for r in c.repairs],
        "ent": [_public(e, full) for e in c.entries],
        "dev": dev,
        "coord": c.coords,
        "bat": [_public(b, full) for b in c.batteries],
        "bk": c.backup,
        "res": c.res,
        "sup": c.sup or {"unhealthy": [], "unsupported": []},
        "log": c.logs if full else {d: {k: v for k, v in s.items() if k != "tpl"} for d, s in c.logs.items()},
        "cert": [_public(x, full) for x in c.certs],
        "bl": baseline,
        "open": open_keys,
        "mon": mon,
        "card": card_version,
        "paused": False,
    }
    if c.url:
        payload["url"] = c.url
    return payload


VOLATILE_PATHS = (("ha", "uptime_s"), ("agent", "skew_s"))


def content_hash(payload: dict[str, Any]) -> str:
    """Hash without volatile fields so an unchanged home does not resend every 5 minutes."""
    clone = {k: (dict(v) if isinstance(v, dict) else v) for k, v in payload.items()}
    for outer, inner in VOLATILE_PATHS:
        if isinstance(clone.get(outer), dict):
            clone[outer].pop(inner, None)
    if isinstance(clone.get("dev"), dict):
        clone["dev"].pop("inv", None)
    return hashlib.sha256(canonical_json(clone)).hexdigest()
