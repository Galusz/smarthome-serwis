"""Text and binary encodings shared by the SHS1 protocol (no Home Assistant imports)."""

from __future__ import annotations

import base64
import json
import struct
from typing import Any

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_DECODE = {c: i for i, c in enumerate(CROCKFORD_ALPHABET)}
# Human-friendly aliases (Crockford): O->0, I/L->1.
_CROCKFORD_DECODE.update({"O": 0, "I": 1, "L": 1})


class EncodingError(ValueError):
    """Raised for malformed encoded input."""


def b64e(data: bytes) -> str:
    """Base64url without padding (all JSON byte fields in the protocol)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str, *, expected_len: int | None = None) -> bytes:
    """Decode base64url without padding. Rejects standard-alphabet and padded input."""
    if not isinstance(text, str):
        raise EncodingError("base64 field must be a string")
    if any(c in text for c in "+/= \n\r\t"):
        raise EncodingError("not unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as err:  # binascii.Error is a ValueError
        raise EncodingError("invalid base64url") from err
    if b64e(raw) != text:
        # Non-canonical encoding (garbage in the trailing bits).
        raise EncodingError("non-canonical base64url")
    if expected_len is not None and len(raw) != expected_len:
        raise EncodingError(f"expected {expected_len} bytes, got {len(raw)}")
    return raw


def crockford32_encode(data: bytes, nbits: int | None = None) -> str:
    """Encode bytes (or the first ``nbits`` bits) MSB-first in Crockford Base32.

    The bit string is zero-padded on the right to a multiple of 5 bits.
    """
    if nbits is None:
        nbits = len(data) * 8
    value = int.from_bytes(data, "big") if data else 0
    total = len(data) * 8
    value >>= total - nbits  # keep the first nbits bits
    pad = -nbits % 5
    value <<= pad
    nchars = (nbits + pad) // 5
    out = []
    for i in range(nchars - 1, -1, -1):
        out.append(CROCKFORD_ALPHABET[(value >> (5 * i)) & 31])
    return "".join(out)


def crockford32_decode_bits(text: str) -> tuple[int, int]:
    """Decode Crockford text to (integer value, number of bits)."""
    value = 0
    for ch in text:
        try:
            value = (value << 5) | _CROCKFORD_DECODE[ch]
        except KeyError as err:
            raise EncodingError(f"invalid character {ch!r}") from err
    return value, len(text) * 5


def lp(data: bytes) -> bytes:
    """Length-prefixed field: u16be(len) || data."""
    if len(data) > 0xFFFF:
        raise EncodingError("lp() field longer than 65535 bytes")
    return struct.pack(">H", len(data)) + data


def canonical_json(obj: Any) -> bytes:
    """Compact JSON as produced by the reference sender.

    Receivers never re-serialize: signatures and AAD cover the bytes on the wire.
    This function only fixes *how the Python sender* serializes (key order as given,
    no whitespace, UTF-8 without escaping) so that test vectors are reproducible.
    """
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def parse_json_object(raw: bytes) -> dict[str, Any]:
    """Strict UTF-8 JSON object parser (rejects NaN/Infinity and duplicate keys)."""

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in pairs:
            if key in out:
                raise EncodingError(f"duplicate JSON key {key!r}")
            out[key] = val
        return out

    def _no_const(name: str) -> Any:
        raise EncodingError(f"invalid JSON constant {name}")

    try:
        text = raw.decode("utf-8")
        obj = json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_const)
    except (ValueError, RecursionError) as err:
        # ValueError covers JSONDecodeError, UnicodeDecodeError and int() limits (> 4300 digits).
        raise EncodingError("invalid JSON") from err
    if not isinstance(obj, dict):
        raise EncodingError("JSON must be an object")
    return obj
