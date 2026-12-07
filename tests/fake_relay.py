"""Stateful fake relay on top of ``aioclient_mock`` with a built-in fake Manager.

It follows the relay state machine of SPEC 4.3 closely enough to drive the real config flow,
pairing client and runtime; ``mode`` switches simulate attacks and failures.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any

from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker, AiohttpClientMockResponse
from yarl import URL

from custom_components.smarthome_serwis.protocol import container as C
from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.protocol import pairing as P
from custom_components.smarthome_serwis.protocol.encoding import b64d, b64e
from tools.fake_manager import FakeTeam

RELAY = "https://relay.test"


@dataclass
class Session:
    id: str
    code: str
    pair_token: str
    commit: bytes
    state: str = "waiting_join"
    bundle: bytes | None = None
    agent_sign_pub: bytes | None = None
    nonce_a: bytes | None = None
    agent_sig: bytes | None = None
    reason: str | None = None
    agent_id: str | None = None
    agent_token: str | None = None
    token_delivered: bool = False


@dataclass
class FakeRelay:
    team: FakeTeam
    mode: str = "ok"  # ok | expire | manager_abort | quota | mitm_bundle | no_confirm | bad_token
    auto_join: bool = True
    sessions: dict[str, Session] = field(default_factory=dict)
    snapshots: list[bytes] = field(default_factory=list)
    alerts: list[tuple[bytes, str]] = field(default_factory=list)
    heartbeats: list[dict] = field(default_factory=list)
    going_down: list[dict] = field(default_factory=list)
    unpairs: list[bytes] = field(default_factory=list)
    agent_token: str | None = None
    agent_sign_pub: bytes | None = None
    fail: str | None = None  # None | "down" | "gone" | "auth" | "429"
    dl_version_reported: int | None = None
    card_version_reported: int | None = None
    mocker: AiohttpClientMocker | None = None
    polls: int = 0

    def install(self, mocker: AiohttpClientMocker) -> FakeRelay:
        self.mocker = mocker
        for method in ("get", "post", "put", "delete", "patch"):
            mocker.request(method, re.compile(re.escape(RELAY) + r"/.*"), side_effect=self._handle)
        return self

    # ---------------------------------------------------------------------------------------
    def _resp(self, method: str, url: URL, status: int = 200, body: Any = None, headers=None) -> AiohttpClientMockResponse:
        return AiohttpClientMockResponse(method, url, status=HTTPStatus(status),
                                         json=body if body is not None else None, headers=headers)

    def _headers(self) -> dict[str, str]:
        assert self.mocker is not None
        return dict(self.mocker.mock_calls[-1][3] or {})

    async def _handle(self, method: str, url: URL, data: Any) -> AiohttpClientMockResponse:
        path = url.path
        method = method.upper()
        hdrs = self._headers()
        if self.fail == "down":
            from aiohttp import ClientConnectionError  # noqa: PLC0415

            return AiohttpClientMockResponse(method, url, exc=ClientConnectionError("down"))
        if path == "/v1/pair/sessions" and method == "POST":
            return self._create(method, url, data)
        m = re.fullmatch(r"/v1/pair/sessions/([^/]+)(/[a-z-]+)?", path)
        if m:
            return self._pair(method, url, m.group(1), m.group(2) or "", data, hdrs)
        if path.startswith("/v1/agent/"):
            return self._agent(method, url, path, data, hdrs)
        return self._resp(method, url, 404, {"error": "not_found"})

    def _create(self, method, url, data) -> AiohttpClientMockResponse:
        if self.fail == "429":
            return self._resp(method, url, 429, {"error": "rate_limited"}, headers={"Retry-After": "60"})
        commit = b64d(data["commit"], expected_len=32)
        sid = "ps_" + os.urandom(6).hex()
        s = Session(sid, f"{int.from_bytes(os.urandom(3), 'big') % 1000000:06d}", b64e(os.urandom(32)), commit)
        self.sessions[sid] = s
        return self._resp(method, url, 201, {"session_id": sid, "code": s.code, "pair_token": s.pair_token,
                                             "expires_at": 4102444800000, "poll_ms": 1000})

    def _manager_join(self, s: Session) -> None:
        if self.mode == "quota":
            s.state, s.reason = "aborted", "house_limit"
            return
        if self.mode == "expire":
            s.state = "expired"
            return
        bundle = self.team.bundle()
        if self.mode == "mitm_bundle":
            # Relay swaps in a bundle of its own team (attacker keys).
            bundle = FakeTeam().bundle()
        s.bundle, s.state = bundle, "bundle_ready"

    def _pair(self, method, url, sid, action, data, hdrs) -> AiohttpClientMockResponse:
        s = self.sessions.get(sid)
        if s is None:
            return self._resp(method, url, 404, {"error": "not_found"})
        if hdrs.get("Authorization") != f"Bearer {s.pair_token}":
            return self._resp(method, url, 401, {"error": "unauthorized"})
        if action == "" and method == "GET":
            self.polls += 1
            if s.state == "waiting_join" and self.auto_join:
                self._manager_join(s)
            body: dict[str, Any] = {"state": s.state, "server_time": 1}
            if s.state == "bundle_ready":
                body["bundle"] = b64e(s.bundle)
            if s.state == "aborted":
                body["reason"] = s.reason
            if s.state == "agent_confirmed" and self.mode != "no_confirm":
                self._finish(s)
                body["state"] = s.state
            if s.state == "done" and not s.token_delivered:
                body.update(agent_id=s.agent_id, agent_token=s.agent_token)
                s.token_delivered = True
            return self._resp(method, url, 200, body)
        if action == "/reveal":
            if s.state != "bundle_ready":
                return self._resp(method, url, 409, {"error": "bad_state"})
            s.agent_sign_pub = b64d(data["agent_sign_pub"], expected_len=32)
            s.nonce_a = b64d(data["nonce_a"], expected_len=32)
            if not P.check_commit(s.commit, s.agent_sign_pub, s.nonce_a):
                s.state, s.reason = "aborted", "commit_mismatch"
                return self._resp(method, url, 204)
            s.state = "revealed"
            return self._resp(method, url, 204)
        if action == "/agent-confirm":
            t = P.transcript(s.id, s.code, s.agent_sign_pub, s.nonce_a, s.bundle)
            sig = b64d(data["sig"], expected_len=64)
            if not P.verify_confirm(s.agent_sign_pub, t, sig):
                return self._resp(method, url, 400, {"error": "bad_signature"})
            s.agent_sig, s.state = sig, "agent_confirmed"
            return self._resp(method, url, 204)
        if action == "/abort":
            s.state, s.reason = "aborted", data.get("reason")
            return self._resp(method, url, 204)
        return self._resp(method, url, 404, {"error": "not_found"})

    def _finish(self, s: Session) -> None:
        # The fake Manager confirms the same transcript; relay creates the agent.
        t = P.transcript(s.id, s.code, s.agent_sign_pub, s.nonce_a, s.bundle)
        assert P.verify_confirm(self.team.devices[0].sign_pub, t, P.sign_confirm(self.team.devices[0].sign_seed, t))
        s.agent_id = K.agent_id_from_sign_pub(s.agent_sign_pub)
        s.agent_token = b64e(os.urandom(32))
        s.state = "done"
        self.agent_token = s.agent_token
        self.agent_sign_pub = s.agent_sign_pub

    def _agent(self, method, url, path, data, hdrs) -> AiohttpClientMockResponse:
        if self.fail == "gone":
            return self._resp(method, url, 410, {"error": "gone"})
        if self.fail == "auth" or hdrs.get("Authorization") != f"Bearer {self.agent_token}":
            return self._resp(method, url, 401, {"error": "unauthorized"})
        if self.fail == "429":
            return self._resp(method, url, 429, {"error": "rate_limited"}, headers={"Retry-After": "30"})
        if path == "/v1/agent/heartbeat":
            self.heartbeats.append(data)
            return self._resp(method, url, 200, {
                "server_time": 0, "dl_version": self.dl_version_reported or self.team.dl_version,
                "card_version": self.card_version_reported or self.team.card_version, "next_s": 60, "commands": []})
        if path == "/v1/agent/device-list":
            return self._resp(method, url, 200, {"version": self.team.dl_version, "blob": b64e(self.team.dl_bytes())})
        if path == "/v1/agent/card":
            return self._resp(method, url, 200, {"version": self.team.card_version, "blob": b64e(self.team.card_bytes())})
        if path == "/v1/agent/snapshot":
            c = C.parse(data)
            C.verify(c, self.agent_sign_pub)
            self.snapshots.append(bytes(data))
            return self._resp(method, url, 204)
        if path == "/v1/agent/alert":
            c = C.parse(data)
            C.verify(c, self.agent_sign_pub)
            self.alerts.append((bytes(data), hdrs.get("X-SHS-Push", "")))
            return self._resp(method, url, 202, {"msg_id": "m" + hashlib.sha256(data).hexdigest()[:16]})
        if path == "/v1/agent/going-down":
            self.going_down.append(data)
            return self._resp(method, url, 204)
        if path == "/v1/agent/unpair":
            c = C.parse(data)
            C.verify(c, self.agent_sign_pub)
            self.unpairs.append(bytes(data))
            return self._resp(method, url, 204)
        return self._resp(method, url, 404, {"error": "not_found"})

    # helpers for assertions
    def open_last_snapshot(self, dev_index: int = 0) -> dict:
        return self.team.open(self.snapshots[-1], self.agent_sign_pub, dev_index).payload

    def open_alerts(self, dev_index: int = 0) -> list[dict]:
        return [self.team.open(env, self.agent_sign_pub, dev_index).payload for env, _ in self.alerts]


def json_body(data: Any) -> Any:
    return json.loads(data) if isinstance(data, (bytes, str)) else data
