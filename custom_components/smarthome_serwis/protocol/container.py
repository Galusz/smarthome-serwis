"""SHS1 binary container and envelope encryption (SPEC 5.4).

Layout (all integers big-endian)::

    0        4   magic  "SHS1"
    4        1   ver    = 1
    5        1   kind   (KIND_*)
    6        2   hlen   u16
    8     hlen   header UTF-8 JSON, serialized once by the sender
    8+hlen   4   blen   u32
    12+hlen blen body
    12+hlen+blen 64 sig Ed25519 over bytes [0, 12+hlen+blen)
"""

from __future__ import annotations

import os
import struct
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .crypto import (
    CryptoError,
    Rng,
    aead_decrypt,
    aead_encrypt,
    ed25519_sign,
    ed25519_verify,
    hkdf_sha256,
    x25519_generate,
    x25519_public,
    x25519_shared,
)
from .encoding import EncodingError, b64d, b64e, canonical_json, parse_json_object
from .replay import ReplayError, ReplayGuard

MAGIC = b"SHS1"
VERSION = 1
SIG_LEN = 64
FIXED_OVERHEAD = 12 + SIG_LEN  # magic..hlen (8) + blen (4) + sig (64)

KIND_SNAPSHOT = 1
KIND_ALERT = 2
KIND_DEVICE_LIST = 3
KIND_CARD = 4
KIND_UNPAIR = 5
KIND_KV = 6
KIND_GRANT = 7
KIND_BUNDLE = 8

KIND_NAMES = {
    KIND_SNAPSHOT: "snapshot",
    KIND_ALERT: "alert",
    KIND_DEVICE_LIST: "device_list",
    KIND_CARD: "card",
    KIND_UNPAIR: "unpair",
    KIND_KV: "kv",
    KIND_GRANT: "grant",
    KIND_BUNDLE: "bundle",
}
KIND_BY_NAME = {v: k for k, v in KIND_NAMES.items()}
RECIPIENT_KINDS = {KIND_SNAPSHOT, KIND_ALERT, KIND_GRANT}
PLAIN_KINDS = {KIND_DEVICE_LIST, KIND_CARD, KIND_UNPAIR, KIND_BUNDLE}

ALERT_PAD_STEP = 512
# The largest bucket is 252 KiB so that a snapshot envelope with 10 recipients stays <= 256 KiB.
SNAPSHOT_BUCKETS = (4 * 1024, 16 * 1024, 64 * 1024, 252 * 1024)
SMALL_PAD_STEP = 256  # kv, grant
MAX_DECOMPRESSED = 1024 * 1024
MAX_RECIPIENTS = 10
WRAP_NONCE = b"\x00" * 12
ZLIB_LEVEL = 6


class ContainerError(ValueError):
    """Malformed, unauthenticated or replayed container."""


@dataclass(frozen=True)
class Container:
    kind: int
    header_bytes: bytes
    header: dict[str, Any]
    body: bytes
    sig: bytes
    signed: bytes  # bytes [0, 12+hlen+blen)
    aad: bytes  # bytes [0, 8+hlen)
    raw: bytes

    @property
    def sid(self) -> str:
        return self.header["sid"]


# --- framing -----------------------------------------------------------------------


def build(kind: int, header: dict[str, Any] | bytes, body: bytes, sign_seed: bytes) -> bytes:
    header_bytes = header if isinstance(header, bytes) else canonical_json(header)
    return _frame(kind, header_bytes, body, sign_seed)


def _frame(kind: int, header_bytes: bytes, body: bytes, sign_seed: bytes) -> bytes:
    if kind not in KIND_NAMES:
        raise ContainerError("unknown kind")
    if len(header_bytes) > 0xFFFF:
        raise ContainerError("header too long")
    if len(body) > 0xFFFFFFFF:
        raise ContainerError("body too long")
    prefix = MAGIC + bytes([VERSION, kind]) + struct.pack(">H", len(header_bytes)) + header_bytes
    signed = prefix + struct.pack(">I", len(body)) + body
    return signed + ed25519_sign(sign_seed, signed)


def parse(data: bytes, *, max_size: int | None = None) -> Container:
    """Step (1) of the receive order: length and bounds checks + header JSON. No crypto."""
    if not isinstance(data, (bytes, bytearray)):
        raise ContainerError("container must be bytes")
    data = bytes(data)
    if max_size is not None and len(data) > max_size:
        raise ContainerError("container too large")
    if len(data) < FIXED_OVERHEAD:
        raise ContainerError("truncated container")
    if data[:4] != MAGIC:
        raise ContainerError("bad magic")
    if data[4] != VERSION:
        raise ContainerError("unsupported version")
    kind = data[5]
    if kind not in KIND_NAMES:
        raise ContainerError("unknown kind")
    (hlen,) = struct.unpack(">H", data[6:8])
    if 8 + hlen + 4 + SIG_LEN > len(data):
        raise ContainerError("header length out of bounds")
    header_bytes = data[8 : 8 + hlen]
    (blen,) = struct.unpack(">I", data[8 + hlen : 12 + hlen])
    end = 12 + hlen + blen
    if end + SIG_LEN != len(data):
        raise ContainerError("body length mismatch")
    try:
        header = parse_json_object(header_bytes)
    except EncodingError as err:
        raise ContainerError(f"bad header: {err}") from err
    _validate_common_header(header)
    return Container(
        kind=kind,
        header_bytes=header_bytes,
        header=header,
        body=data[12 + hlen : end],
        sig=data[end:],
        signed=data[:end],
        aad=data[: 8 + hlen],
        raw=data,
    )


def _validate_common_header(h: dict[str, Any]) -> None:
    sid, epoch, counter, ts = h.get("sid"), h.get("e"), h.get("c"), h.get("ts")
    if not isinstance(sid, str) or not 1 <= len(sid) <= 64:
        raise ContainerError("bad sid")
    if not isinstance(epoch, str) or len(epoch) != 16 or not _is_lower_hex(epoch):
        raise ContainerError("bad epoch")
    if not _is_int(counter) or counter < 0:
        raise ContainerError("bad counter")
    if not _is_int(ts) or ts < 0:
        raise ContainerError("bad ts")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_lower_hex(s: str) -> bool:
    return all(c in "0123456789abcdef" for c in s)


def verify(container: Container, public: bytes) -> None:
    """Step (2): Ed25519 over the bytes on the wire."""
    if not ed25519_verify(public, container.signed, container.sig):
        raise ContainerError("bad signature")


# --- padding / compression -----------------------------------------------------------


def pad_target(kind: int, length: int) -> int:
    """Total padded plaintext size for a payload of ``length`` bytes (incl. 4-byte prefix)."""
    if kind == KIND_ALERT:
        return max(ALERT_PAD_STEP, -(-length // ALERT_PAD_STEP) * ALERT_PAD_STEP)
    if kind == KIND_SNAPSHOT:
        for bucket in SNAPSHOT_BUCKETS:
            if length <= bucket:
                return bucket
        raise ContainerError("snapshot larger than 252 KiB after compression")
    return max(SMALL_PAD_STEP, -(-length // SMALL_PAD_STEP) * SMALL_PAD_STEP)


def compress_and_pad(kind: int, payload_json: bytes) -> bytes:
    z = zlib.compress(payload_json, ZLIB_LEVEL)
    return pad_bytes(kind, z)


def pad_bytes(kind: int, z: bytes) -> bytes:
    inner = struct.pack(">I", len(z)) + z
    return inner + b"\x00" * (pad_target(kind, len(inner)) - len(inner))


def unpad_and_decompress(padded: bytes, limit: int = MAX_DECOMPRESSED) -> bytes:
    """Steps (6)+(7): strip ``u32 len || z || zeros`` and inflate with a hard limit."""
    if len(padded) < 4:
        raise ContainerError("padded plaintext too short")
    (zlen,) = struct.unpack(">I", padded[:4])
    if 4 + zlen > len(padded):
        raise ContainerError("bad padding length")
    if any(padded[4 + zlen :]):
        raise ContainerError("non-zero padding")
    d = zlib.decompressobj()
    try:
        out = d.decompress(padded[4 : 4 + zlen], limit + 1)
    except zlib.error as err:
        raise ContainerError("bad zlib stream") from err
    if len(out) > limit or d.unconsumed_tail:
        raise ContainerError("decompressed payload over limit")
    if not d.eof or d.unused_data:
        raise ContainerError("truncated or trailing zlib data")
    return out


# --- recipient envelopes (snapshot, alert, grant) ---------------------------------------


def _wrap_info(sid: str, kind: int) -> bytes:
    return b"shs/v1/wrap|" + sid.encode("utf-8") + b"|" + KIND_NAMES[kind].encode("ascii")


def wrap_key(
    eph_priv: bytes, eph_pub: bytes, dev_id: str, enc_pub: bytes, sid: str, kind: int, k: bytes
) -> bytes:
    ss = x25519_shared(eph_priv, enc_pub)
    kek = hkdf_sha256(ss, eph_pub + enc_pub, _wrap_info(sid, kind), 32)
    return aead_encrypt(kek, WRAP_NONCE, k, dev_id.encode("utf-8"))


def unwrap_key(
    my_enc_priv: bytes, my_enc_pub: bytes, my_dev_id: str, eph_pub: bytes, sid: str, kind: int, w: bytes
) -> bytes:
    ss = x25519_shared(my_enc_priv, eph_pub)
    kek = hkdf_sha256(ss, eph_pub + my_enc_pub, _wrap_info(sid, kind), 32)
    return aead_decrypt(kek, WRAP_NONCE, w, my_dev_id.encode("utf-8"))


@dataclass(frozen=True)
class Recipient:
    dev_id: str
    enc_pub: bytes


@dataclass(frozen=True)
class SealTrace:
    """Intermediate values, exported to test vectors."""

    content_key: bytes
    nonce: bytes
    eph_priv: bytes
    eph_pub: bytes
    padded: bytes
    header_bytes: bytes
    envelope: bytes


def seal(
    kind: int,
    payload: dict[str, Any] | bytes,
    *,
    sid: str,
    sign_seed: bytes,
    epoch: str,
    counter: int,
    ts: int,
    recipients: Iterable[Recipient],
    dlv: int | None = None,
    rng: Rng = os.urandom,
    padded: bytes | None = None,
) -> SealTrace:
    """Encrypt ``payload`` for each recipient (new ``eph`` and ``K`` per message)."""
    if kind not in RECIPIENT_KINDS:
        raise ContainerError("kind is not a recipient envelope")
    recips = list(recipients)
    if not recips:
        raise ContainerError("no recipients")
    if len(recips) > MAX_RECIPIENTS:
        raise ContainerError("too many recipients")
    if padded is None:
        payload_json = payload if isinstance(payload, bytes) else canonical_json(payload)
        padded = compress_and_pad(kind, payload_json)
    content_key = rng(32)
    nonce = rng(12)
    eph_priv, eph_pub = x25519_generate(rng)
    header: dict[str, Any] = {"sid": sid, "e": epoch, "c": counter, "ts": ts, "n": b64e(nonce)}
    if kind in (KIND_SNAPSHOT, KIND_ALERT):
        if dlv is None:
            raise ContainerError("dlv required for snapshot/alert")
        header["dlv"] = dlv
    header["eph"] = b64e(eph_pub)
    header["r"] = [
        {"d": r.dev_id, "w": b64e(wrap_key(eph_priv, eph_pub, r.dev_id, r.enc_pub, sid, kind, content_key))}
        for r in recips
    ]
    header_bytes = canonical_json(header)
    aad = MAGIC + bytes([VERSION, kind]) + struct.pack(">H", len(header_bytes)) + header_bytes
    body = aead_encrypt(content_key, nonce, padded, aad)
    envelope = _frame(kind, header_bytes, body, sign_seed)
    return SealTrace(content_key, nonce, eph_priv, eph_pub, padded, header_bytes, envelope)


def seal_team(
    payload: dict[str, Any] | bytes,
    *,
    team_key: bytes,
    sid: str,
    sign_seed: bytes,
    epoch: str,
    counter: int,
    ts: int,
    key: str,
    ver: int,
    rng: Rng = os.urandom,
) -> bytes:
    """``kind=kv``: encrypted with K_team, signed with dev_sign."""
    payload_json = payload if isinstance(payload, bytes) else canonical_json(payload)
    padded = compress_and_pad(KIND_KV, payload_json)
    nonce = rng(12)
    header = {"sid": sid, "e": epoch, "c": counter, "ts": ts, "n": b64e(nonce), "key": key, "ver": ver}
    header_bytes = canonical_json(header)
    aad = MAGIC + bytes([VERSION, KIND_KV]) + struct.pack(">H", len(header_bytes)) + header_bytes
    body = aead_encrypt(team_key, nonce, padded, aad)
    return _frame(KIND_KV, header_bytes, body, sign_seed)


@dataclass(frozen=True)
class Opened:
    container: Container
    payload: dict[str, Any]


SignerLookup = Callable[[str], bytes | None]


def open_envelope(
    data: bytes,
    *,
    my_dev_id: str,
    my_enc_priv: bytes,
    signer_lookup: SignerLookup,
    now_ms: int,
    replay: ReplayGuard | None = None,
    expected_kinds: set[int] | None = None,
    max_size: int = 300 * 1024,
) -> Opened:
    """Receive order (1)..(8) from SPEC 5.4 for snapshot/alert/grant envelopes."""
    c = parse(data, max_size=max_size)  # (1)
    if c.kind not in RECIPIENT_KINDS or (expected_kinds and c.kind not in expected_kinds):
        raise ContainerError("unexpected kind")
    pub = signer_lookup(c.sid)
    if pub is None:
        raise ContainerError("unknown signer")
    verify(c, pub)  # (2)
    h = c.header
    if replay is not None:  # (3)
        try:
            replay.check(c.sid, h["e"], h["c"], h["ts"], now_ms)
        except ReplayError as err:
            raise ContainerError(f"replay: {err}") from err
    elif h["ts"] >= now_ms + 10 * 60 * 1000:
        raise ContainerError("timestamp too far in the future")
    try:
        nonce = b64d(h.get("n"), expected_len=12)
        eph_pub = b64d(h.get("eph"), expected_len=32)
        recips = h.get("r")
        if not isinstance(recips, list):
            raise ContainerError("bad recipients")
        mine = [r for r in recips if isinstance(r, dict) and r.get("d") == my_dev_id]
        if len(mine) != 1:
            raise ContainerError("not a recipient")
        w = b64d(mine[0].get("w"), expected_len=48)
    except EncodingError as err:
        raise ContainerError(f"bad header field: {err}") from err
    my_enc_pub = x25519_public(my_enc_priv)
    try:
        k = unwrap_key(my_enc_priv, my_enc_pub, my_dev_id, eph_pub, c.sid, c.kind, w)  # (4)
        padded = aead_decrypt(k, nonce, c.body, c.aad)  # (5)
    except CryptoError as err:
        raise ContainerError(f"decryption failed: {err}") from err
    payload_json = unpad_and_decompress(padded)  # (6)+(7)
    try:
        payload = parse_json_object(payload_json)  # (8)
    except EncodingError as err:
        raise ContainerError(f"bad payload: {err}") from err
    if replay is not None:
        replay.accept(c.sid, h["e"], h["c"], h["ts"], now_ms)
    return Opened(c, payload)


def open_team(
    data: bytes,
    *,
    team_key: bytes,
    signer_lookup: SignerLookup,
    now_ms: int,
    replay: ReplayGuard | None = None,
) -> Opened:
    c = parse(data, max_size=80 * 1024)
    if c.kind != KIND_KV:
        raise ContainerError("unexpected kind")
    pub = signer_lookup(c.sid)
    if pub is None:
        raise ContainerError("unknown signer")
    verify(c, pub)
    h = c.header
    if replay is not None:
        try:
            replay.check(c.sid, h["e"], h["c"], h["ts"], now_ms)
        except ReplayError as err:
            raise ContainerError(f"replay: {err}") from err
    try:
        nonce = b64d(h.get("n"), expected_len=12)
        padded = aead_decrypt(team_key, nonce, c.body, c.aad)
    except (EncodingError, CryptoError) as err:
        raise ContainerError(f"decryption failed: {err}") from err
    try:
        payload = parse_json_object(unpad_and_decompress(padded))
    except EncodingError as err:
        raise ContainerError(f"bad payload: {err}") from err
    if replay is not None:
        replay.accept(c.sid, h["e"], h["c"], h["ts"], now_ms)
    return Opened(c, payload)


# --- plain signed objects (device_list, card, unpair, bundle) --------------------------


def build_plain(
    kind: int,
    body_obj: dict[str, Any] | None,
    *,
    sid: str,
    sign_seed: bytes,
    epoch: str,
    counter: int,
    ts: int,
) -> bytes:
    if kind not in PLAIN_KINDS:
        raise ContainerError("kind is not a plain signed object")
    header = {"sid": sid, "e": epoch, "c": counter, "ts": ts}
    body = b"" if body_obj is None else canonical_json(body_obj)
    return build(kind, header, body, sign_seed)


def open_plain(
    data: bytes, *, kind: int, public: bytes | None = None, signer_lookup: SignerLookup | None = None,
    max_size: int = 64 * 1024,
) -> tuple[Container, dict[str, Any] | None]:
    c = parse(data, max_size=max_size)
    if c.kind != kind:
        raise ContainerError("unexpected kind")
    pub = public if public is not None else (signer_lookup(c.sid) if signer_lookup else None)
    if pub is None:
        raise ContainerError("unknown signer")
    verify(c, pub)
    if not c.body:
        return c, None
    try:
        return c, parse_json_object(c.body)
    except EncodingError as err:
        raise ContainerError(f"bad body: {err}") from err
