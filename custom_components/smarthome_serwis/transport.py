"""HTTP client for the relay (SPEC 4.3). Usable without Home Assistant (e2e tests)."""

from __future__ import annotations

import asyncio
import json
import random
from typing import Any

import aiohttp

from .const import BACKOFF_JITTER, BACKOFF_MAX_S, BACKOFF_MIN_S, HTTP_CONNECT_TIMEOUT_S, HTTP_TOTAL_TIMEOUT_S
from .protocol.encoding import b64e

OCTET = "application/octet-stream"


class RelayError(Exception):
    """Relay answered with an error status."""

    def __init__(self, status: int, code: str = "", message: str = "", retry_after: float | None = None) -> None:
        super().__init__(f"{status} {code} {message}".strip())
        self.status = status
        self.code = code
        self.retry_after = retry_after


class RelayUnreachable(RelayError):
    """Network error, timeout or 5xx."""

    def __init__(self, reason: str) -> None:
        super().__init__(0, "unreachable", reason)
        self.reason = reason


class RelayAuthError(RelayError):
    """401/403: token rejected."""


class RelayGone(RelayError):
    """410: the installer removed this home (care ended)."""


class Backoff:
    """1 s -> 2 -> 4 ... -> 5 min, +/-20 % jitter."""

    def __init__(self, minimum: float = BACKOFF_MIN_S, maximum: float = BACKOFF_MAX_S, jitter: float = BACKOFF_JITTER,
                 rand: random.Random | None = None) -> None:
        self.minimum, self.maximum, self.jitter = minimum, maximum, jitter
        self.failures = 0
        self._rand = rand or random.Random()

    def next_delay(self) -> float:
        base = min(self.maximum, self.minimum * (2 ** self.failures))
        self.failures += 1
        return base * (1 + self._rand.uniform(-self.jitter, self.jitter))

    def reset(self) -> None:
        self.failures = 0


class RelayClient:
    def __init__(self, session: aiohttp.ClientSession, base_url: str) -> None:
        self._session = session
        self.base_url = base_url.rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=HTTP_TOTAL_TIMEOUT_S, sock_connect=HTTP_CONNECT_TIMEOUT_S)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: Any = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if data is not None:
            hdrs["Content-Type"] = OCTET
        tmo = aiohttp.ClientTimeout(total=timeout, sock_connect=min(timeout, HTTP_CONNECT_TIMEOUT_S)) if timeout else self._timeout
        try:
            async with self._session.request(
                method, self.base_url + path, json=json_body, data=data, headers=hdrs, timeout=tmo
            ) as resp:
                raw = await resp.read()
                status = resp.status
                retry_after = resp.headers.get("Retry-After")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
            raise RelayUnreachable(type(err).__name__) from err
        body: Any = None
        if raw:
            try:
                body = json.loads(raw)
            except ValueError:
                body = raw
        if status >= 400:
            code = body.get("error", "") if isinstance(body, dict) else ""
            message = body.get("message", "") if isinstance(body, dict) else ""
            ra = float(retry_after) if retry_after and retry_after.replace(".", "", 1).isdigit() else None
            if status >= 500:
                raise RelayUnreachable(f"http_{status}")
            if status in (401, 403):
                raise RelayAuthError(status, code, message)
            if status == 410:
                raise RelayGone(status, code, message)
            raise RelayError(status, code, message, ra)
        return status, body

    # -- pairing (agent side) ----------------------------------------------------------------
    async def create_pair_session(self, commit: bytes, agent_ver: str, ha_ver: str) -> dict[str, Any]:
        _, body = await self._request(
            "POST", "/v1/pair/sessions", json_body={"v": 1, "commit": b64e(commit), "agent_ver": agent_ver, "ha_ver": ha_ver}
        )
        return body

    async def get_pair_session(self, session_id: str, pair_token: str) -> dict[str, Any]:
        _, body = await self._request("GET", f"/v1/pair/sessions/{session_id}", token=pair_token)
        return body

    async def reveal(self, session_id: str, pair_token: str, agent_sign_pub: bytes, nonce_a: bytes) -> None:
        await self._request(
            "POST", f"/v1/pair/sessions/{session_id}/reveal", token=pair_token,
            json_body={"agent_sign_pub": b64e(agent_sign_pub), "nonce_a": b64e(nonce_a)},
        )

    async def agent_confirm(self, session_id: str, pair_token: str, sig: bytes) -> None:
        await self._request("POST", f"/v1/pair/sessions/{session_id}/agent-confirm", token=pair_token,
                            json_body={"sig": b64e(sig)})

    async def abort(self, session_id: str, pair_token: str, reason: str) -> None:
        await self._request("POST", f"/v1/pair/sessions/{session_id}/abort", token=pair_token,
                            json_body={"reason": reason}, timeout=5)

    # -- agent work ------------------------------------------------------------------------------
    async def heartbeat(self, token: str, body: dict[str, Any]) -> dict[str, Any]:
        _, resp = await self._request("POST", "/v1/agent/heartbeat", token=token, json_body=body)
        return resp

    async def device_list(self, token: str) -> dict[str, Any]:
        _, resp = await self._request("GET", "/v1/agent/device-list", token=token)
        return resp

    async def card(self, token: str) -> dict[str, Any]:
        _, resp = await self._request("GET", "/v1/agent/card", token=token)
        return resp

    async def snapshot(self, token: str, envelope: bytes) -> None:
        await self._request("POST", "/v1/agent/snapshot", token=token, data=envelope)

    async def alert(self, token: str, envelope: bytes, push: str) -> str:
        _, resp = await self._request("POST", "/v1/agent/alert", token=token, data=envelope, headers={"X-SHS-Push": push})
        return resp.get("msg_id", "") if isinstance(resp, dict) else ""

    async def going_down(self, token: str, expect_s: int, timeout: float) -> None:
        await self._request("POST", "/v1/agent/going-down", token=token, json_body={"expect_s": expect_s}, timeout=timeout)

    async def unpair(self, token: str, envelope: bytes, timeout: float) -> None:
        await self._request("POST", "/v1/agent/unpair", token=token, data=envelope, timeout=timeout)
