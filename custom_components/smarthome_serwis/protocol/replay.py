"""Replay protection with (epoch, counter) + signed timestamp (SPEC 5.6)."""

from __future__ import annotations

import os
from collections import OrderedDict
from dataclasses import dataclass, field

from .crypto import Rng

WINDOW = 64
NEW_EPOCH_TS_SLACK_MS = 5 * 60 * 1000
FUTURE_TS_LIMIT_MS = 10 * 60 * 1000


class ReplayError(ValueError):
    """Message rejected by the replay guard."""


class Sender:
    """Per-process sender state: random 64-bit epoch (memory only), counter from 0."""

    def __init__(self, rng: Rng = os.urandom) -> None:
        self.epoch = rng(8).hex()
        self.counter = 0

    def next(self) -> tuple[str, int]:
        value = (self.epoch, self.counter)
        self.counter += 1
        return value


@dataclass
class _PeerState:
    last_epoch: str
    max_counter: int
    last_ts: int
    recent: OrderedDict[tuple[str, int], None] = field(default_factory=OrderedDict)


class ReplayGuard:
    """Receiver-side replay window, one state per sender id (``sid``).

    Accept when (always) ``ts < now + 10 min`` and ``(epoch, counter)`` was not seen
    among the last 64 accepted ids, and either
      * ``epoch == last_epoch`` and ``counter > max_counter - 64`` (reordering allowed), or
      * the epoch is new and ``ts > last_ts - 5 min`` (sender restarted / restored backup).
    """

    def __init__(self) -> None:
        self._peers: dict[str, _PeerState] = {}

    def check(self, sid: str, epoch: str, counter: int, ts: int, now_ms: int) -> None:
        """Raise ReplayError if the message must be rejected; does not record it."""
        if ts >= now_ms + FUTURE_TS_LIMIT_MS:
            raise ReplayError("timestamp too far in the future")
        peer = self._peers.get(sid)
        if peer is None:
            return
        if (epoch, counter) in peer.recent:
            raise ReplayError("duplicate (epoch, counter)")
        if epoch == peer.last_epoch:
            if counter <= peer.max_counter - WINDOW:
                raise ReplayError("counter outside replay window")
            return
        if ts <= peer.last_ts - NEW_EPOCH_TS_SLACK_MS:
            raise ReplayError("new epoch with stale timestamp")

    def accept(self, sid: str, epoch: str, counter: int, ts: int, now_ms: int) -> None:
        """Check and record. Call only after the signature was verified."""
        self.check(sid, epoch, counter, ts, now_ms)
        peer = self._peers.get(sid)
        if peer is None:
            peer = self._peers[sid] = _PeerState(epoch, counter, ts)
        elif epoch != peer.last_epoch:
            peer.last_epoch = epoch
            peer.max_counter = counter
        else:
            peer.max_counter = max(peer.max_counter, counter)
        peer.last_ts = max(peer.last_ts, ts)
        peer.recent[(epoch, counter)] = None
        while len(peer.recent) > WINDOW:
            peer.recent.popitem(last=False)

    # Persistence helpers (the phone keeps this state across restarts).
    def to_dict(self) -> dict:
        return {
            sid: {
                "e": p.last_epoch,
                "c": p.max_counter,
                "ts": p.last_ts,
                "recent": [[e, c] for e, c in p.recent],
            }
            for sid, p in self._peers.items()
        }

    @classmethod
    def from_dict(cls, data: dict) -> ReplayGuard:
        guard = cls()
        for sid, p in data.items():
            state = _PeerState(p["e"], p["c"], p["ts"])
            for e, c in p.get("recent", []):
                state.recent[(e, c)] = None
            guard._peers[sid] = state
        return guard
