"""Root-cause suppression and packing of alert items into one payload (SPEC 3.6, 3.8)."""

from __future__ import annotations

import hashlib
import os
import zlib
from typing import Any

from .. import const as C
from ..protocol.encoding import canonical_json
from .rules import ROOT_CAUSE_TYPES, Condition

SEV_ORDER = {C.SEV_CRIT: 0, C.SEV_WARN: 1, C.SEV_INFO: 2}
# Compressed payload must fit the 512-byte padded block (minus the 4-byte length prefix).
MAX_COMPRESSED = C.ALERT_PAYLOAD_TARGET - 4


def root_causes(conditions: dict[str, Condition], open_keys: set[str]) -> dict[str, str]:
    """``{domain: root_key}`` for integrations whose coordinator/entry is failing."""
    roots: dict[str, str] = {}
    for key in list(conditions) + sorted(open_keys):
        t, _, obj = key.partition(":")
        if t in ROOT_CAUSE_TYPES and (key in conditions or key in open_keys):
            # coordinator_lost wins over entry_failed for the same integration
            if obj not in roots or t == "coordinator_lost":
                roots[obj] = key
    return roots


def item_from(cond: Condition, state: str, *, full: bool, sev: str | None = None, push: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"t": cond.t, "sev": sev or cond.sev, "key": cond.obj, "st": state}
    p = dict(cond.p)
    if full and cond.name:
        p["name"] = cond.name[: C.NAME_MAX]
    if p:
        item["p"] = p
    item["_push"] = push or cond.push
    return item


def resolved_item(t: str, obj: str, sev: str) -> dict[str, Any]:
    push = C.PUSH_NORMAL if sev == C.SEV_CRIT else C.PUSH_NONE
    return {"t": t, "sev": sev, "key": obj, "st": "resolved", "_push": push}


def group_id(items: list[dict[str, Any]]) -> str:
    root = next((i for i in items if i["t"] in ROOT_CAUSE_TYPES), items[0])
    return hashlib.sha256(f"{root['t']}:{root['key']}".encode()).hexdigest()[:16]


def pack(items: list[dict[str, Any]], now_ms: int, rng=os.urandom) -> tuple[dict[str, Any], str, list[dict]]:
    """Order by severity, keep at most 5 items that fit 512 B compressed; rest -> ``more``.

    Returns (payload, push priority, items actually included).
    """
    ordered = sorted(items, key=lambda i: (SEV_ORDER.get(i["sev"], 3), i["st"] != "open", i["t"], i["key"]))
    push = max((i["_push"] for i in ordered), key=lambda p: C.PUSH_RANK[p], default=C.PUSH_NONE)
    take = min(len(ordered), C.ALERT_MAX_ITEMS)
    while True:
        chosen = [{k: v for k, v in i.items() if not k.startswith("_")} for i in ordered[:take]]
        payload = {"v": C.SCHEMA_VERSION, "id": rng(8).hex(), "grp": group_id(ordered[: max(take, 1)]),
                   "ts": now_ms, "it": chosen, "more": len(ordered) - take}
        if take <= 1 or len(zlib.compress(canonical_json(payload), 6)) <= MAX_COMPRESSED:
            break
        take -= 1
    # A single oversized item (e.g. a 200-character emoji report) is sent as is: padding grows
    # to the next 512-byte step and the relay delivers it as tickle + fetch if > 2048 B.
    return payload, push, ordered[:take]
