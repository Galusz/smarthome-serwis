"""Two Stores (SPEC 3.11): keys (never in diagnostics) and state (debounced, at most every 5 min)."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .const import STATE_SAVE_DELAY_S, STORE_KEYS, STORE_STATE, STORE_VERSION


class AgentStores:
    def __init__(self, hass: HomeAssistant) -> None:
        self.keys: Store[dict[str, Any]] = Store(hass, STORE_VERSION, STORE_KEYS, private=True, atomic_writes=True)
        self.state: Store[dict[str, Any]] = Store(hass, STORE_VERSION, STORE_STATE, private=True, atomic_writes=True)
        self.state_data: dict[str, Any] = {}
        self.closed = False  # set on unload: no more writes from this instance (remove must win)

    async def async_load(self) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        keys = await self.keys.async_load()
        self.state_data = await self.state.async_load() or {}
        return keys, self.state_data

    async def async_save_keys(self, data: dict[str, Any]) -> None:
        await self.keys.async_save(data)

    async def async_save_state_now(self) -> None:
        if not self.closed:
            await self.state.async_save(self.state_data)

    def schedule_state_save(self, delay: float = STATE_SAVE_DELAY_S) -> None:
        """Debounced write; HA flushes pending delayed saves on shutdown (final write)."""
        if not self.closed:
            self.state.async_delay_save(lambda: self.state_data, delay)

    async def async_close(self) -> None:
        """Final write on unload; afterwards this instance never writes again.

        A delayed save left pending here would fire after ``async_remove_entry`` (which uses its own
        Store instance) deleted the file and bring the state file back after uninstall.
        """
        await self.async_save_state_now()
        self.closed = True

    async def async_remove(self) -> None:
        await self.keys.async_remove()
        await self.state.async_remove()
