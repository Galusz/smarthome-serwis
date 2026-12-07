"""Device registry: inventory, unavailable devices, batteries (SPEC 3.4)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from homeassistant.const import PERCENTAGE, STATE_ON, STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant, State
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er

from ..const import BATTERY_REPORT_PCT, DEVICE_UNAVAILABLE_MIN_S, DOMAIN, NAME_MAX
from ..redact import trim_name

PRIVATE_DOMAINS = {"person", "device_tracker", "zone"}


def short_id(device_id: str) -> str:
    """Random registry id, first 12 hex characters (no names)."""
    return device_id.replace("-", "")[:12]


@dataclass
class DeviceInfoRow:
    id: str
    domain: str
    mf: str | None
    mo: str | None
    mid: str | None
    sw: str | None
    name: str | None
    area: str | None
    battery: bool = False
    entity_ids: list[str] = field(default_factory=list)


def _device_domain(hass: HomeAssistant, device: dr.DeviceEntry) -> str:
    entry_id = getattr(device, "primary_config_entry", None) or next(iter(device.config_entries), None)
    entry = hass.config_entries.async_get_entry(entry_id) if entry_id else None
    return entry.domain if entry else "unknown"


def _ms(state: State) -> int:
    return int(state.last_changed.timestamp() * 1000)


def collect_devices(hass: HomeAssistant, now_ms: int) -> tuple[dict, list[dict], dict[str, DeviceInfoRow]]:
    """Return (dev section incl. internal fields, battery list, rows by short id)."""
    dev_reg, ent_reg, area_reg = dr.async_get(hass), er.async_get(hass), ar.async_get(hass)
    by_device: dict[str, list[er.RegistryEntry]] = {}
    for entry in ent_reg.entities.values():
        if entry.device_id and entry.disabled_by is None and entry.domain not in PRIVATE_DOMAINS:
            by_device.setdefault(entry.device_id, []).append(entry)

    rows: dict[str, DeviceInfoRow] = {}
    by_domain: Counter[str] = Counter()
    unavailable, batteries = [], []
    for device in dev_reg.devices.values():
        if device.disabled_by is not None or device.entry_type is dr.DeviceEntryType.SERVICE:
            continue
        domain = _device_domain(hass, device)
        if domain == DOMAIN:
            continue
        area = area_reg.async_get_area(device.area_id) if device.area_id else None
        row = DeviceInfoRow(
            id=short_id(device.id),
            domain=domain,
            mf=device.manufacturer,
            mo=device.model,
            mid=getattr(device, "model_id", None),
            sw=device.sw_version,
            name=trim_name(device.name_by_user or device.name, NAME_MAX),
            area=trim_name(area.name if area else None, NAME_MAX),
        )
        rows[row.id] = row
        by_domain[domain] += 1

        states = []
        pct, low = None, False
        for ent in by_device.get(device.id, []):
            state = hass.states.get(ent.entity_id)
            if state is None:
                continue
            row.entity_ids.append(ent.entity_id)
            states.append(state)
            dc = state.attributes.get("device_class")
            if dc == "battery":
                row.battery = True
                if ent.domain == "sensor" and state.attributes.get("unit_of_measurement") == PERCENTAGE:
                    try:
                        value = round(float(state.state))
                    except (ValueError, OverflowError):  # "unknown", "nan", "inf"
                        continue
                    pct = value if pct is None else min(pct, value)  # several battery sensors: the weakest
                elif ent.domain == "binary_sensor" and state.state == STATE_ON:
                    low = True
        if states and all(s.state == STATE_UNAVAILABLE for s in states):
            since = max(_ms(s) for s in states)
            if now_ms - since >= DEVICE_UNAVAILABLE_MIN_S * 1000:
                unavailable.append({"id": row.id, "d": domain, "mf": row.mf, "mo": row.mo, "since": since,
                                    "bat": row.battery, "_name": row.name, "_area": row.area})
        if (pct is not None and pct <= BATTERY_REPORT_PCT) or low:
            item = {"id": row.id, "d": domain, "mf": row.mf, "mo": row.mo, "pct": pct, "_name": row.name}
            if low:
                item["low"] = True
            batteries.append(item)

    unavailable.sort(key=lambda x: (x["since"], x["id"]))
    batteries.sort(key=lambda x: (x["pct"] if x["pct"] is not None else -1, x["id"]))
    inventory = [
        {"id": r.id, "d": r.domain, "mf": r.mf, "mo": r.mo, "mid": r.mid, "sw": r.sw, "_name": r.name, "_area": r.area}
        for r in sorted(rows.values(), key=lambda r: (r.domain, r.id))
    ]
    section = {"n": len(rows), "by": dict(sorted(by_domain.items())), "un": unavailable, "inv": inventory}
    return section, batteries, rows
