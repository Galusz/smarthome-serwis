"""Repairs raised by the agent itself (SPEC 3.9, 4.3 DELETE agent -> 410)."""

from __future__ import annotations

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, ISSUE_AUTH_FAILED, ISSUE_CARE_ENDED, ISSUE_RELAY_UNREACHABLE

_SEVERITY = {
    ISSUE_RELAY_UNREACHABLE: ir.IssueSeverity.WARNING,
    ISSUE_CARE_ENDED: ir.IssueSeverity.WARNING,
    ISSUE_AUTH_FAILED: ir.IssueSeverity.ERROR,
}


@callback
def async_raise_issue(hass: HomeAssistant, issue_id: str) -> None:
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id,
        is_fixable=False,
        is_persistent=False,
        severity=_SEVERITY[issue_id],
        translation_key=issue_id,
    )


@callback
def async_clear_issue(hass: HomeAssistant, issue_id: str) -> None:
    ir.async_delete_issue(hass, DOMAIN, issue_id)


@callback
def async_clear_all(hass: HomeAssistant) -> None:
    for issue_id in _SEVERITY:
        ir.async_delete_issue(hass, DOMAIN, issue_id)
