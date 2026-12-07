"""Cryptographic primitives and key derivations (SPEC 5.1-5.3).

Thin wrappers over ``cryptography`` (an HA core dependency) that work on raw bytes,
so the same values can be written to test vectors and reproduced in Dart.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .encoding import (
    CROCKFORD_ALPHABET,
    EncodingError,
    crockford32_decode_bits,
    crockford32_encode,
)

Rng = Callable[[int], bytes]

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw
_RAW_PRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()

SALT_V1 = b"shs/v1"


class CryptoError(ValueError):
    """Signature / decryption / key-format failure."""


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# --- Ed25519 -----------------------------------------------------------------


def ed25519_public(seed: bytes) -> bytes:
    """Public key (32 B) for a 32-byte Ed25519 private seed."""
    if len(seed) != 32:
        raise CryptoError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(_RAW, _RAW_PUB)


def ed25519_generate(rng: Rng = os.urandom) -> tuple[bytes, bytes]:
    """Return (seed, public)."""
    seed = rng(32)
    return seed, ed25519_public(seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- X25519 ------------------------------------------------------------------


def x25519_public(private: bytes) -> bytes:
    if len(private) != 32:
        raise CryptoError("X25519 private key must be 32 bytes")
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(_RAW, _RAW_PUB)


def x25519_generate(rng: Rng = os.urandom) -> tuple[bytes, bytes]:
    """Return (private, public). The private scalar is stored unclamped (RFC 7748 clamps on use)."""
    priv = rng(32)
    return priv, x25519_public(priv)


def x25519_shared(private: bytes, peer_public: bytes) -> bytes:
    if len(peer_public) != 32:
        raise CryptoError("X25519 public key must be 32 bytes")
    try:
        shared = X25519PrivateKey.from_private_bytes(private).exchange(
            X25519PublicKey.from_public_bytes(peer_public)
        )
    except ValueError as err:  # all-zero shared secret (low-order point)
        raise CryptoError("invalid X25519 peer key") from err
    return shared


# --- HKDF / AEAD ---------------------------------------------------------------


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as err:
        raise CryptoError("AEAD authentication failed") from err


# --- Identifiers (SPEC 5.2) ----------------------------------------------------


def team_id_from_owner(owner_sign_pub: bytes) -> str:
    return crockford32_encode(sha256(owner_sign_pub)[:10])


def dev_id_from_sign_pub(dev_sign_pub: bytes) -> str:
    return "d" + crockford32_encode(sha256(dev_sign_pub)[:10])


def agent_id_from_sign_pub(agent_sign_pub: bytes) -> str:
    return "a" + crockford32_encode(sha256(agent_sign_pub)[:10])


def owner_sign_seed(recovery_seed: bytes) -> bytes:
    return hkdf_sha256(recovery_seed, SALT_V1, b"owner-sign", 32)


def team_key(recovery_seed: bytes) -> bytes:
    return hkdf_sha256(recovery_seed, SALT_V1, b"team-data/1", 32)


def short_fingerprint(public: bytes) -> str:
    """Human fingerprint for diagnostics, e.g. ``K7QF-3M2A`` (40 bits of SHA-256)."""
    text = crockford32_encode(sha256(public)[:5])
    return f"{text[:4]}-{text[4:]}"


# --- Recovery code (SPEC 5.3) ----------------------------------------------------


def _recovery_checksum(seed: bytes) -> int:
    digest = sha256(seed)
    return (digest[0] << 2) | (digest[1] >> 6)  # 10 bits


def recovery_code_encode(seed: bytes) -> str:
    """16-byte seed -> ``XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`` (128 + 10 checksum bits)."""
    if len(seed) != 16:
        raise CryptoError("recovery seed must be 16 bytes")
    value = (int.from_bytes(seed, "big") << 10) | _recovery_checksum(seed)  # 138 bits
    value <<= 2  # +2 zero padding bits = 140 bits = 28 characters
    text = "".join(CROCKFORD_ALPHABET[(value >> (5 * i)) & 31] for i in range(27, -1, -1))
    return "-".join(text[i : i + 4] for i in range(0, 28, 4))


class RecoveryCodeError(CryptoError):
    """Recovery code has a typo (bad checksum) or wrong length."""


def recovery_code_decode(code: str) -> bytes:
    """Tolerates lowercase, spaces, hyphens and O->0, I/L->1."""
    cleaned = "".join(ch for ch in code.upper() if ch not in " -\t\n")
    if len(cleaned) != 28:
        raise RecoveryCodeError("recovery code must have 28 characters")
    try:
        value, _ = crockford32_decode_bits(cleaned)
    except EncodingError as err:
        raise RecoveryCodeError(str(err)) from err
    if value & 0b11:
        raise RecoveryCodeError("padding bits must be zero")
    value >>= 2
    checksum = value & 0x3FF
    seed = (value >> 10).to_bytes(16, "big")
    if checksum != _recovery_checksum(seed):
        raise RecoveryCodeError("checksum mismatch")
    return seed
