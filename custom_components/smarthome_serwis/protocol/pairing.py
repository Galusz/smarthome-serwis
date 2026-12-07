"""Commit-reveal pairing with a 6-digit SAS (SPEC 5.5) and team documents.

Both sides use these helpers: the agent (config flow) and the Manager
(reproduced in Dart; ``tools``/e2e use the Python version as a fake phone).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Any

from .container import (
    KIND_BUNDLE,
    KIND_CARD,
    KIND_DEVICE_LIST,
    KIND_UNPAIR,
    Container,
    ContainerError,
    build_plain,
    open_plain,
    parse,
)
from .crypto import (
    Rng,
    dev_id_from_sign_pub,
    ed25519_public,
    ed25519_sign,
    ed25519_verify,
    hkdf_sha256,
    sha256,
    team_id_from_owner,
)
from .encoding import EncodingError, b64d, b64e, lp, parse_json_object

COMMIT_PREFIX = b"shs/v1/commit"
TRANSCRIPT_PREFIX = b"shs/v1/pair"
CONFIRM_PREFIX = b"shs/v1/pair-confirm"
RECOVER_PREFIX = b"shs/v1/recover"
DEVICE_REG_PREFIX = b"shs/v1/device-reg"
SAS_SALT = b"shs/v1/sas"
SAS_INFO = b"sas6"
MAX_TEAM_DEVICES = 10
CARE_LEVELS = ("none", "basic", "premium")


class PairingError(ValueError):
    """Pairing material failed verification (treat as a security error)."""


def make_commit(agent_sign_pub: bytes, nonce_a: bytes) -> bytes:
    return sha256(COMMIT_PREFIX + agent_sign_pub + nonce_a)


def check_commit(commit: bytes, agent_sign_pub: bytes, nonce_a: bytes) -> bool:
    return len(nonce_a) == 32 and len(agent_sign_pub) == 32 and make_commit(agent_sign_pub, nonce_a) == commit


def transcript(session_id: str, code: str, agent_sign_pub: bytes, nonce_a: bytes, bundle_bytes: bytes) -> bytes:
    return sha256(
        TRANSCRIPT_PREFIX
        + lp(session_id.encode("utf-8"))
        + lp(code.encode("utf-8"))
        + lp(agent_sign_pub)
        + lp(nonce_a)
        + lp(bundle_bytes)
    )


def sas_number(t: bytes) -> int:
    (value,) = struct.unpack(">Q", hkdf_sha256(t, SAS_SALT, SAS_INFO, 8))
    return value % 1_000_000


def format_sas(number: int) -> str:
    text = f"{number:06d}"
    return f"{text[:3]} {text[3:]}"


def confirm_message(t: bytes) -> bytes:
    return CONFIRM_PREFIX + t


def sign_confirm(seed: bytes, t: bytes) -> bytes:
    return ed25519_sign(seed, confirm_message(t))


def verify_confirm(public: bytes, t: bytes, sig: bytes) -> bool:
    return ed25519_verify(public, confirm_message(t), sig)


def recover_message(team_id: str, uid: str, server_nonce: bytes) -> bytes:
    return RECOVER_PREFIX + lp(team_id.encode()) + lp(uid.encode()) + lp(server_nonce)


def device_reg_message(uid: str) -> bytes:
    """Proof of possession of dev_sign for ``POST /v1/devices``: ``"shs/v1/device-reg" || lp(uid)``."""
    return DEVICE_REG_PREFIX + lp(uid.encode("utf-8"))


def sign_device_reg(dev_seed: bytes, uid: str) -> bytes:
    return ed25519_sign(dev_seed, device_reg_message(uid))


# --- team documents -------------------------------------------------------------------


@dataclass(frozen=True)
class TeamDevice:
    dev_id: str
    enc_pub: bytes
    sign_pub: bytes
    added: int


@dataclass(frozen=True)
class DeviceList:
    team_id: str
    version: int
    issued: int
    owner_sign_pub: bytes
    devices: tuple[TeamDevice, ...]
    raw: bytes

    def device(self, dev_id: str) -> TeamDevice | None:
        return next((d for d in self.devices if d.dev_id == dev_id), None)

    def sign_pub_of(self, dev_id: str) -> bytes | None:
        d = self.device(dev_id)
        return d.sign_pub if d else None


def build_device_list(
    *, owner_seed: bytes, version: int, issued: int, devices: list[TeamDevice], epoch: str, counter: int, ts: int
) -> bytes:
    owner_pub = ed25519_public(owner_seed)
    team_id = team_id_from_owner(owner_pub)
    body = {
        "team_id": team_id,
        "v": version,
        "issued": issued,
        "owner_sign_pub": b64e(owner_pub),
        "devices": [
            {"dev_id": d.dev_id, "enc_pub": b64e(d.enc_pub), "sign_pub": b64e(d.sign_pub), "added": d.added}
            for d in devices
        ],
    }
    return build_plain(
        KIND_DEVICE_LIST, body, sid=team_id, sign_seed=owner_seed, epoch=epoch, counter=counter, ts=ts
    )


def parse_device_list(data: bytes, owner_sign_pub: bytes) -> DeviceList:
    """Verify signature by the pinned owner key and every derivation inside."""
    try:
        c, body = open_plain(data, kind=KIND_DEVICE_LIST, public=owner_sign_pub)
    except ContainerError as err:
        raise PairingError(f"device list: {err}") from err
    if body is None:
        raise PairingError("device list: empty body")
    team_id = team_id_from_owner(owner_sign_pub)
    if c.sid != team_id or body.get("team_id") != team_id:
        raise PairingError("device list: team_id does not match owner key")
    try:
        if b64d(body.get("owner_sign_pub"), expected_len=32) != owner_sign_pub:
            raise PairingError("device list: owner key mismatch")
        version, issued = body.get("v"), body.get("issued")
        if not isinstance(version, int) or version < 1 or not isinstance(issued, int):
            raise PairingError("device list: bad version")
        raw_devices = body.get("devices")
        if not isinstance(raw_devices, list) or not 1 <= len(raw_devices) <= MAX_TEAM_DEVICES:
            raise PairingError("device list: bad device count")
        devices = []
        seen: set[str] = set()
        for d in raw_devices:
            sign_pub = b64d(d.get("sign_pub"), expected_len=32)
            enc_pub = b64d(d.get("enc_pub"), expected_len=32)
            dev_id = d.get("dev_id")
            if dev_id != dev_id_from_sign_pub(sign_pub) or dev_id in seen:
                raise PairingError("device list: dev_id does not match sign_pub")
            seen.add(dev_id)
            added = d.get("added", 0)
            if not isinstance(added, int) or isinstance(added, bool):
                added = 0  # informational only; never let a malformed value escape as ValueError/OverflowError
            devices.append(TeamDevice(dev_id, enc_pub, sign_pub, added))
    except (EncodingError, AttributeError, TypeError) as err:
        raise PairingError(f"device list: {err}") from err
    return DeviceList(team_id, version, issued, owner_sign_pub, tuple(devices), bytes(data))


@dataclass(frozen=True)
class CareCard:
    version: int
    company: str
    phone: str = ""
    email: str = ""
    hours: str = ""
    emergency: str = ""
    care: str = "basic"
    care_until: str | None = None
    crit_dev: tuple[str, ...] = ()
    backup_external: bool = False
    signer: str = ""
    raw: bytes = field(default=b"", repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "v": self.version,
            "company": self.company,
            "phone": self.phone,
            "email": self.email,
            "hours": self.hours,
            "emergency": self.emergency,
            "care": self.care,
            "care_until": self.care_until,
            "crit_dev": list(self.crit_dev),
            "backup_external": self.backup_external,
        }


def build_card(card: dict[str, Any], *, dev_seed: bytes, epoch: str, counter: int, ts: int) -> bytes:
    sid = dev_id_from_sign_pub(ed25519_public(dev_seed))
    return build_plain(KIND_CARD, card, sid=sid, sign_seed=dev_seed, epoch=epoch, counter=counter, ts=ts)


def _str(body: dict[str, Any], key: str, limit: int) -> str:
    val = body.get(key, "")
    if val is None:
        return ""
    if not isinstance(val, str):
        raise PairingError(f"card: {key} must be a string")
    return val[:limit]


def parse_card(data: bytes, dl: DeviceList) -> CareCard:
    """Card must be signed by a device on the current team list."""
    try:
        c, body = open_plain(data, kind=KIND_CARD, signer_lookup=dl.sign_pub_of)
    except ContainerError as err:
        raise PairingError(f"card: {err}") from err
    if body is None:
        raise PairingError("card: empty body")
    version = body.get("v")
    if not isinstance(version, int) or version < 1:
        raise PairingError("card: bad version")
    care = body.get("care", "basic")
    if care not in CARE_LEVELS:
        raise PairingError("card: bad care level")
    crit = body.get("crit_dev", [])
    if not isinstance(crit, list) or not all(isinstance(x, str) and len(x) <= 32 for x in crit):
        raise PairingError("card: bad crit_dev")
    care_until = body.get("care_until")
    if care_until is not None and not isinstance(care_until, str):
        raise PairingError("card: bad care_until")
    return CareCard(
        version=version,
        company=_str(body, "company", 80),
        phone=_str(body, "phone", 40),
        email=_str(body, "email", 80),
        hours=_str(body, "hours", 80),
        emergency=_str(body, "emergency", 80),
        care=care,
        care_until=care_until,
        crit_dev=tuple(crit[:200]),
        backup_external=bool(body.get("backup_external", False)),
        signer=c.sid,
        raw=bytes(data),
    )


@dataclass(frozen=True)
class Bundle:
    team_id: str
    owner_sign_pub: bytes
    device_list: DeviceList
    card: CareCard
    nonce_m: bytes
    manager_dev_id: str
    raw: bytes


def build_bundle(
    *,
    dev_seed: bytes,
    owner_sign_pub: bytes,
    dl_bytes: bytes,
    card_bytes: bytes,
    nonce_m: bytes,
    epoch: str,
    counter: int,
    ts: int,
) -> bytes:
    sid = dev_id_from_sign_pub(ed25519_public(dev_seed))
    body = {
        "team_id": team_id_from_owner(owner_sign_pub),
        "owner_sign_pub": b64e(owner_sign_pub),
        "dl": b64e(dl_bytes),
        "card": b64e(card_bytes),
        "nonce_m": b64e(nonce_m),
    }
    return build_plain(KIND_BUNDLE, body, sid=sid, sign_seed=dev_seed, epoch=epoch, counter=counter, ts=ts)


def verify_bundle(data: bytes) -> Bundle:
    """Agent side, step 4: bundle signed by a device on a list signed by the owner key."""
    try:
        c = open_plain_unverified(data)
        body = c[1]
        owner_pub = b64d(body.get("owner_sign_pub"), expected_len=32)
        dl = parse_device_list(b64d(body.get("dl")), owner_pub)
        if body.get("team_id") != dl.team_id:
            raise PairingError("bundle: team_id mismatch")
        signer_pub = dl.sign_pub_of(c[0].sid)
        if signer_pub is None:
            raise PairingError("bundle: signer not on the device list")
        open_plain(data, kind=KIND_BUNDLE, public=signer_pub)
        card = parse_card(b64d(body.get("card")), dl)
        nonce_m = b64d(body.get("nonce_m"), expected_len=32)
    except PairingError:
        raise
    except (ValueError, AttributeError, TypeError) as err:  # ContainerError/EncodingError are ValueErrors
        raise PairingError(f"bundle: {err}") from err
    return Bundle(dl.team_id, owner_pub, dl, card, nonce_m, c[0].sid, bytes(data))


def open_plain_unverified(data: bytes) -> tuple[Container, dict[str, Any]]:
    """Parse a bundle before its signer is known (signature checked right after)."""
    c = parse(data, max_size=64 * 1024)
    if c.kind != KIND_BUNDLE:
        raise ContainerError("unexpected kind")
    try:
        return c, parse_json_object(c.body)
    except EncodingError as err:
        raise ContainerError(f"bad body: {err}") from err


def build_unpair(*, agent_id: str, agent_seed: bytes, epoch: str, counter: int, ts: int) -> bytes:
    return build_plain(KIND_UNPAIR, None, sid=agent_id, sign_seed=agent_seed, epoch=epoch, counter=counter, ts=ts)


@dataclass
class AgentPairingSecrets:
    agent_seed: bytes
    agent_sign_pub: bytes
    nonce_a: bytes
    commit: bytes

    @classmethod
    def generate(cls, rng: Rng = os.urandom) -> AgentPairingSecrets:
        seed = rng(32)
        pub = ed25519_public(seed)
        nonce = rng(32)
        return cls(seed, pub, nonce, make_commit(pub, nonce))
