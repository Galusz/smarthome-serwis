"""Container/Core fallbacks: disk via shutil, RAM via cgroup v2 or /proc/meminfo (executor only)."""

from __future__ import annotations

import os
import shutil

CGROUP_MAX = "/sys/fs/cgroup/memory.max"
CGROUP_CURRENT = "/sys/fs/cgroup/memory.current"
MEMINFO = "/proc/meminfo"


def disk_usage(path: str) -> dict[str, float]:
    du = shutil.disk_usage(path)
    gb = 1024**3
    return {"total": du.total / gb, "used": du.used / gb, "free": du.free / gb}


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return None


def memory_percent(cgroup_max: str = CGROUP_MAX, cgroup_current: str = CGROUP_CURRENT, meminfo: str = MEMINFO) -> float | None:
    limit, current = _read(cgroup_max), _read(cgroup_current)
    if limit and current and limit != "max":
        try:
            return round(100.0 * int(current) / int(limit), 1)
        except (ValueError, ZeroDivisionError):
            pass
    text = _read(meminfo)
    if not text:
        return None
    values: dict[str, int] = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            values[key] = int(parts[0])
    total, avail = values.get("MemTotal"), values.get("MemAvailable")
    if not total or avail is None:
        return None
    return round(100.0 * (total - avail) / total, 1)


def file_size_mb(path: str) -> float | None:
    try:
        return round(os.path.getsize(path) / (1024 * 1024), 1)
    except OSError:
        return None
