"""'Fake installer' (Manager app) built on the same protocol package (SPEC 3.1 tools/).

Used by the pytest suite (fake relay) and by the e2e script against a real relay.
Runs with any Python that has ``cryptography`` and ``aiohttp`` (e.g. ~/havenv/bin/python).
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_PKG = Path(__file__).resolve().parents[1] / "custom_components" / "smarthome_serwis"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

from protocol import container as C  # noqa: E402
from protocol import crypto as K  # noqa: E402
from protocol import pairing as P  # noqa: E402
from protocol.encoding import b64d, b64e  # noqa: E402
from protocol.replay import ReplayGuard, Sender  # noqa: E402

DEFAULT_CARD = {
    "company": "Marek Elektro",
    "phone": "+48 600 100 200",
    "email": "serwis@marek.pl",
    "hours": "pn–pt 8–18",
    "emergency": "+48 600 100 200 (tylko Premium)",
    "care": "basic",
    "care_until": "2027-03-31",
    "crit_dev": [],
    "backup_external": False,
}


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass
class FakeDevice:
    sign_seed: bytes
    enc_priv: bytes
    sign_pub: bytes = b""
    enc_pub: bytes = b""
    dev_id: str = ""
    replay: ReplayGuard = field(default_factory=ReplayGuard)

    def __post_init__(self) -> None:
        self.sign_pub = K.ed25519_public(self.sign_seed)
        self.enc_pub = K.x25519_public(self.enc_priv)
        self.dev_id = K.dev_id_from_sign_pub(self.sign_pub)

    @classmethod
    def random(cls) -> FakeDevice:
        return cls(os.urandom(32), os.urandom(32))


class FakeTeam:
    def __init__(self, n_devices: int = 1, *, card: dict[str, Any] | None = None, recovery_seed: bytes | None = None) -> None:
        self.recovery_seed = recovery_seed or os.urandom(16)
        self.owner_seed = K.owner_sign_seed(self.recovery_seed)
        self.owner_pub = K.ed25519_public(self.owner_seed)
        self.team_id = K.team_id_from_owner(self.owner_pub)
        self.team_key = K.team_key(self.recovery_seed)
        self.devices = [FakeDevice.random() for _ in range(n_devices)]
        self.dl_version = 1
        self.card = {**DEFAULT_CARD, **(card or {})}
        self.card_version = 1
        self.sender = Sender()

    # documents
    def dl_bytes(self) -> bytes:
        e, c = self.sender.next()
        return P.build_device_list(
            owner_seed=self.owner_seed, version=self.dl_version, issued=_now_ms(),
            devices=[P.TeamDevice(d.dev_id, d.enc_pub, d.sign_pub, 0) for d in self.devices], epoch=e, counter=c, ts=_now_ms(),
        )

    def card_bytes(self, signer: int = 0) -> bytes:
        e, c = self.sender.next()
        return P.build_card({"v": self.card_version, **self.card}, dev_seed=self.devices[signer].sign_seed,
                            epoch=e, counter=c, ts=_now_ms())

    def bundle(self, nonce_m: bytes | None = None, signer: int = 0) -> bytes:
        e, c = self.sender.next()
        return P.build_bundle(dev_seed=self.devices[signer].sign_seed, owner_sign_pub=self.owner_pub, dl_bytes=self.dl_bytes(),
                              card_bytes=self.card_bytes(signer), nonce_m=nonce_m or os.urandom(32), epoch=e, counter=c, ts=_now_ms())

    def add_device(self) -> FakeDevice:
        dev = FakeDevice.random()
        self.devices.append(dev)
        self.dl_version += 1
        return dev

    # receiving
    def open(self, envelope: bytes, agent_sign_pub: bytes, dev_index: int = 0, now_ms: int | None = None) -> C.Opened:
        dev = self.devices[dev_index]
        return C.open_envelope(envelope, my_dev_id=dev.dev_id, my_enc_priv=dev.enc_priv,
                               signer_lookup=lambda sid: agent_sign_pub if sid == K.agent_id_from_sign_pub(agent_sign_pub) else None,
                               now_ms=now_ms or _now_ms(), replay=dev.replay)


class ManagerPairing:
    """Manager side of SPEC 5.5 over the real relay HTTP API (Firebase token = test token in dev)."""

    def __init__(self, session: Any, base_url: str, id_token: str, team: FakeTeam, device_index: int = 0) -> None:
        self.session = session
        self.base = base_url.rstrip("/")
        self.team = team
        self.dev = team.devices[device_index]
        self.headers = {"Authorization": f"Bearer {id_token}", "X-SHS-Dev": self.dev.dev_id}

    @property
    def uid(self) -> str:
        """Firebase uid behind the token (the dev relay's fake auth: ``Bearer test:<uid>``)."""
        token = self.headers["Authorization"].removeprefix("Bearer ")
        return token.split(":", 1)[1] if token.startswith(("test:", "revoked:")) else token
        self.session_id = ""
        self.code = ""
        self.commit = b""
        self.bundle = b""
        self.agent_sign_pub = b""
        self.transcript = b""

    async def _json(self, method: str, path: str, body: Any = None, expect: tuple[int, ...] = (200, 201, 204)) -> Any:
        async with self.session.request(method, self.base + path, json=body, headers=self.headers) as resp:
            data = await resp.json(content_type=None) if resp.status != 204 else None
            if resp.status not in expect:
                raise RuntimeError(f"{method} {path} -> {resp.status} {data}")
            return data

    async def register(self, fcm_token: str = "fake-fcm-token") -> None:
        await self._json("POST", "/v1/devices", {"dev_id": self.dev.dev_id, "enc_pub": b64e(self.dev.enc_pub),
                                                  "sign_pub": b64e(self.dev.sign_pub), "fcm_token": fcm_token,
                                                  "app": "manager", "app_ver": "0.1.0",
                                                  "sig": b64e(P.sign_device_reg(self.dev.sign_seed, self.uid))})

    async def create_team(self) -> None:
        await self._json("POST", "/v1/teams", {"team_id": self.team.team_id, "owner_sign_pub": b64e(self.team.owner_pub),
                                                "device_list": b64e(self.team.dl_bytes())})

    async def join(self, code: str) -> None:
        data = await self._json("POST", "/v1/pair/join", {"code": code})
        self.session_id, self.code = data["session_id"], code
        self.commit = b64d(data["commit"], expected_len=32)
        self.bundle = self.team.bundle()
        await self._json("POST", f"/v1/pair/sessions/{self.session_id}/bundle", {"bundle": b64e(self.bundle)})

    async def wait_reveal(self, timeout_s: float = 30) -> str:
        import asyncio  # noqa: PLC0415

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            data = await self._json("GET", f"/v1/pair/sessions/{self.session_id}")
            if data.get("agent_sign_pub"):
                pub = b64d(data["agent_sign_pub"], expected_len=32)
                nonce_a = b64d(data["nonce_a"], expected_len=32)
                if not P.check_commit(self.commit, pub, nonce_a):
                    await self._json("POST", f"/v1/pair/sessions/{self.session_id}/abort", {"reason": "commit_mismatch"})
                    raise RuntimeError("commit mismatch: possible MITM")
                self.agent_sign_pub = pub
                self.transcript = P.transcript(self.session_id, self.code, pub, nonce_a, self.bundle)
                return P.format_sas(P.sas_number(self.transcript))
            await asyncio.sleep(0.2)
        raise TimeoutError("agent did not reveal")

    async def confirm(self, offline_after_s: int = 900, offline_push: str = "high") -> str:
        sig = P.sign_confirm(self.dev.sign_seed, self.transcript)
        data = await self._json("POST", f"/v1/pair/sessions/{self.session_id}/manager-confirm",
                                {"sig": b64e(sig), "offline_after_s": offline_after_s, "offline_push": offline_push})
        return data["agent_id"]
