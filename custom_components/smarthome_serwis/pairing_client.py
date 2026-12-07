"""Agent side of pairing (SPEC 5.5, steps 1, 4, 5, 7, 8, 9). Used by the config flow and e2e."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from .const import PAIR_FINISH_TIMEOUT_S, PAIR_POLL_S
from .protocol.crypto import agent_id_from_sign_pub
from .protocol.encoding import b64d
from .protocol.pairing import (
    AgentPairingSecrets,
    Bundle,
    format_sas,
    sas_number,
    sign_confirm,
    transcript,
    verify_bundle,
)
from .transport import RelayClient, RelayError, RelayUnreachable


class PairingAborted(Exception):
    """Ends the flow with an abort reason (translated in strings.json)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


_RELAY_REASONS = {"sas_mismatch": "sas_mismatch", "house_limit": "quota_exceeded", "quota_exceeded": "quota_exceeded",
                  "commit_mismatch": "protocol_error", "security": "protocol_error"}


@dataclass
class PairingResult:
    agent_id: str
    agent_token: str
    agent_seed: bytes
    bundle: Bundle


class AgentPairing:
    def __init__(self, client: RelayClient, *, agent_ver: str, ha_ver: str,
                 now: Callable[[], float] = time.time, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self.client = client
        self.agent_ver, self.ha_ver = agent_ver, ha_ver
        self._now, self._sleep = now, sleep
        self.secrets = AgentPairingSecrets.generate()
        self.session_id = ""
        self.code = ""
        self.pair_token = ""
        self.expires_at = 0
        self.poll_s = PAIR_POLL_S
        self.bundle: Bundle | None = None
        self.transcript = b""
        self.sas = ""

    async def start(self) -> None:
        try:
            resp = await self.client.create_pair_session(self.secrets.commit, self.agent_ver, self.ha_ver)
        except RelayUnreachable as err:
            raise PairingAborted("relay_unreachable") from err
        except RelayError as err:
            raise PairingAborted("relay_unreachable" if err.status == 429 else "protocol_error") from err
        try:
            self.session_id = str(resp["session_id"])
            self.code = str(resp["code"])
            self.pair_token = str(resp["pair_token"])
            self.expires_at = int(resp["expires_at"])
            self.poll_s = max(1.0, min(10.0, int(resp.get("poll_ms", 2000)) / 1000))
        except (KeyError, TypeError, ValueError) as err:
            raise PairingAborted("protocol_error") from err
        if not (self.code.isdigit() and len(self.code) == 6):
            raise PairingAborted("protocol_error")

    @property
    def code_display(self) -> str:
        return f"{self.code[:3]} {self.code[3:]}"

    async def _poll(self, want: set[str], deadline_ms: int) -> dict:
        failures = 0
        while True:
            if self._now() * 1000 > deadline_ms:
                raise PairingAborted("expired")
            try:
                state = await self.client.get_pair_session(self.session_id, self.pair_token)
                failures = 0
            except RelayUnreachable as err:
                failures += 1
                if failures >= 15:
                    raise PairingAborted("relay_unreachable") from err
                await self._sleep(self.poll_s)
                continue
            except RelayError as err:
                if err.status in (401, 404, 410):
                    raise PairingAborted("expired") from err
                raise PairingAborted("protocol_error") from err
            if not isinstance(state, dict):  # empty body or a proxy's HTML page
                raise PairingAborted("protocol_error")
            st = state.get("state")
            if st in want:
                return state
            if st == "expired":
                raise PairingAborted("expired")
            if st == "aborted":
                raise PairingAborted(_RELAY_REASONS.get(state.get("reason", ""), "cancelled"))
            await self._sleep(self.poll_s)

    async def wait_for_bundle(self) -> None:
        """Steps 4-5: wait for the Manager's bundle, verify it, reveal nonce_a, compute SAS."""
        state = await self._poll({"bundle_ready"}, self.expires_at)
        try:
            raw = b64d(state.get("bundle", ""))
            self.bundle = verify_bundle(raw)
        except (ValueError, TypeError, AttributeError) as err:  # EncodingError, PairingError and anything malformed
            await self.abort("cancel")
            raise PairingAborted("protocol_error") from err
        try:
            await self.client.reveal(self.session_id, self.pair_token, self.secrets.agent_sign_pub, self.secrets.nonce_a)
        except RelayUnreachable as err:
            raise PairingAborted("relay_unreachable") from err
        except RelayError as err:
            raise PairingAborted("expired" if err.status in (404, 410) else "protocol_error") from err
        self.transcript = transcript(self.session_id, self.code, self.secrets.agent_sign_pub, self.secrets.nonce_a, raw)
        self.sas = format_sas(sas_number(self.transcript))

    async def confirm(self) -> PairingResult:
        """Step 8-9: sign T, wait for ``done`` with agent_id and agent_token (max 5 min)."""
        assert self.bundle is not None
        sig = sign_confirm(self.secrets.agent_seed, self.transcript)
        try:
            await self.client.agent_confirm(self.session_id, self.pair_token, sig)
        except RelayUnreachable as err:
            raise PairingAborted("relay_unreachable") from err
        except RelayError as err:
            raise PairingAborted("expired" if err.status in (404, 410) else "protocol_error") from err
        deadline = int(self._now() * 1000) + PAIR_FINISH_TIMEOUT_S * 1000
        state = await self._poll({"done"}, deadline)
        agent_id, token = state.get("agent_id"), state.get("agent_token")
        if agent_id != agent_id_from_sign_pub(self.secrets.agent_sign_pub) or not isinstance(token, str) or len(token) < 32:
            raise PairingAborted("protocol_error")
        return PairingResult(agent_id, token, self.secrets.agent_seed, self.bundle)

    async def abort(self, reason: str) -> None:
        if not self.session_id:
            return
        try:
            await self.client.abort(self.session_id, self.pair_token, reason)
        except RelayError:
            pass
