"""Remembers since when a condition holds (persisted in the state Store)."""

from __future__ import annotations


class SinceTracker:
    def __init__(self, data: dict[str, int] | None = None) -> None:
        self.data: dict[str, int] = dict(data or {})

    def observe(self, key: str, active: bool, now_ms: int, since_hint: int | None = None) -> int | None:
        """Return the start of an active condition, or None (and forget it) when inactive."""
        if not active:
            self.data.pop(key, None)
            return None
        if key not in self.data:
            self.data[key] = since_hint if since_hint is not None else now_ms
        return self.data[key]

    def retain(self, prefix: str, active: set[str]) -> None:
        """Forget keys with ``prefix`` that are not in ``active`` (condition gone or object removed)."""
        for key in [k for k in self.data if k.startswith(prefix) and k not in active]:
            del self.data[key]
