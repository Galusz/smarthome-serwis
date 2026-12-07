"""Issue registry (Repairs)."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from ..const import DOMAIN


def collect_repairs(hass: HomeAssistant) -> list[dict]:
    out = []
    for issue in ir.async_get(hass).issues.values():
        if not issue.active or issue.dismissed_version is not None or issue.domain == DOMAIN:
            continue
        out.append(
            {
                "d": issue.domain,
                "key": issue.translation_key or issue.issue_id,
                "sev": str(getattr(issue.severity, "value", issue.severity) or "warning"),
                "fix": bool(issue.is_fixable),
                "at": int(issue.created.timestamp() * 1000),
                "_id": issue.issue_id,
            }
        )
    out.sort(key=lambda x: (x["d"], x["key"], x["_id"]))
    return out
