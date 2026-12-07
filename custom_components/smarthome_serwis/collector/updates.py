"""update.* entities, kind from the entity registry (SPEC 3.4)."""

from __future__ import annotations

from homeassistant.components.update import UpdateEntityFeature
from homeassistant.const import STATE_ON, STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er

from ..redact import redact


def update_kind(entry: er.RegistryEntry | None) -> str:
    if entry is None:
        return "other"
    if entry.platform == "hassio":
        uid = entry.unique_id or ""
        if uid.startswith("home_assistant_core_"):
            return "core"
        if uid.startswith("home_assistant_os_"):
            return "os"
        if uid.startswith("home_assistant_supervisor_"):
            return "supervisor"
        return "addon"
    if entry.platform == "hacs":
        return "hacs"
    return "firmware" if entry.device_id else "other"


def collect_updates(hass: HomeAssistant) -> list[dict]:
    ent_reg = er.async_get(hass)
    dev_reg = dr.async_get(hass)
    out = []
    for state in hass.states.async_all("update"):
        if state.state in (STATE_UNAVAILABLE, STATE_UNKNOWN):
            continue
        attrs = state.attributes
        inst, last = attrs.get("installed_version"), attrs.get("latest_version")
        skipped = attrs.get("skipped_version")
        in_progress = bool(attrs.get("in_progress"))
        if state.state != STATE_ON and not in_progress and not (skipped and skipped == last and last != inst):
            continue
        entry = ent_reg.async_get(state.entity_id)
        if entry is not None and entry.disabled_by is not None:
            continue
        model = None
        if entry is not None and entry.device_id and (dev := dev_reg.async_get(entry.device_id)):
            model = dev.model
        item = {
            "k": update_kind(entry),
            "plat": entry.platform if entry else state.domain,
            "inst": inst,
            "last": last,
            "skip": bool(skipped and skipped == last),
            "prog": in_progress,
            "bk": bool(int(attrs.get("supported_features") or 0) & UpdateEntityFeature.BACKUP),
        }
        if model:
            item["model"] = str(model)[:60]
        title = attrs.get("title")
        if title:
            item["_title"] = redact(str(title), 60)
        out.append(item)
    out.sort(key=lambda x: (x["k"], x["plat"], str(x.get("model", "")), str(x["inst"])))
    return out
