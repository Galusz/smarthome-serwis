"""Negative cases and fuzzing of the SHS1 parser (SPEC 3.14, 9.2: >= 10k cases)."""

from __future__ import annotations

import os
import random
import struct
import time
import zlib

import pytest

from custom_components.smarthome_serwis.protocol import container as C
from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.protocol import pairing as P
from custom_components.smarthome_serwis.protocol.encoding import canonical_json
from custom_components.smarthome_serwis.protocol.replay import ReplayGuard, Sender


@pytest.fixture
def keys():
    agent_seed, agent_pub = K.ed25519_generate()
    devs = []
    for _ in range(2):
        sseed, spub = K.ed25519_generate()
        epriv, epub = K.x25519_generate()
        devs.append((K.dev_id_from_sign_pub(spub), epriv, epub))
    return agent_seed, agent_pub, devs


def _seal(keys, payload, kind=C.KIND_ALERT, ts=None, sender=None):
    agent_seed, _, devs = keys
    sender = sender or Sender()
    e, c = sender.next()
    return C.seal(kind, payload, sid="aTEST", sign_seed=agent_seed, epoch=e, counter=c, ts=ts or int(time.time() * 1000),
                  recipients=[C.Recipient(d, pub) for d, _, pub in devs], dlv=1).envelope


def _open(keys, env, dev=0, replay=None, now=None):
    _, agent_pub, devs = keys
    d, priv, _ = devs[dev]
    return C.open_envelope(env, my_dev_id=d, my_enc_priv=priv, signer_lookup=lambda sid: agent_pub,
                           now_ms=now or int(time.time() * 1000), replay=replay)


def test_roundtrip_both_recipients(keys):
    env = _seal(keys, {"v": 1, "x": "zażółć"})
    assert _open(keys, env, 0).payload == _open(keys, env, 1).payload == {"v": 1, "x": "zażółć"}


def test_fresh_ephemeral_and_key_per_message(keys):
    """Invariant: the zero nonce of the key wrap is safe only because eph is new per message."""
    a, b = C.parse(_seal(keys, {"v": 1})), C.parse(_seal(keys, {"v": 1}))
    assert a.header["eph"] != b.header["eph"]
    assert a.header["n"] != b.header["n"]
    assert a.header["r"][0]["w"] != b.header["r"][0]["w"]


def test_wrong_signer(keys):
    env = _seal(keys, {"v": 1})
    _, _, devs = keys
    other = K.ed25519_generate()[1]
    with pytest.raises(C.ContainerError, match="bad signature"):
        C.open_envelope(env, my_dev_id=devs[0][0], my_enc_priv=devs[0][1], signer_lookup=lambda sid: other,
                        now_ms=int(time.time() * 1000))
    with pytest.raises(C.ContainerError, match="unknown signer"):
        C.open_envelope(env, my_dev_id=devs[0][0], my_enc_priv=devs[0][1], signer_lookup=lambda sid: None,
                        now_ms=int(time.time() * 1000))


def test_not_a_recipient(keys):
    env = _seal(keys, {"v": 1})
    epriv, _ = K.x25519_generate()
    _, agent_pub, _ = keys
    with pytest.raises(C.ContainerError, match="not a recipient"):
        C.open_envelope(env, my_dev_id="dOTHER", my_enc_priv=epriv, signer_lookup=lambda sid: agent_pub,
                        now_ms=int(time.time() * 1000))


def test_recipient_swap_detected(keys):
    """A relay that copies w of device 0 under device 1's id cannot make device 1 decrypt."""
    agent_seed, agent_pub, devs = keys
    env = _seal(keys, {"v": 1})
    c = C.parse(env)
    hdr = dict(c.header)
    hdr["r"] = [{"d": devs[1][0], "w": c.header["r"][0]["w"]}]
    forged = C.build(c.kind, canonical_json(hdr), c.body, agent_seed)  # even re-signed by the agent key
    with pytest.raises(C.ContainerError, match="decryption failed"):
        _open(keys, forged, 1)


def test_ts_in_future_and_replay(keys):
    future = _seal(keys, {"v": 1}, ts=int(time.time() * 1000) + 11 * 60 * 1000)
    with pytest.raises(C.ContainerError, match="future"):
        _open(keys, future)
    guard = ReplayGuard()
    env = _seal(keys, {"v": 1})
    _open(keys, env, replay=guard)
    with pytest.raises(C.ContainerError, match="replay"):
        _open(keys, env, replay=guard)


def test_failed_decryption_does_not_burn_counter(keys):
    """A replayed counter is recorded only after full success (corrupt copy first, then real)."""
    agent_seed, _, devs = keys
    guard = ReplayGuard()
    sender = Sender()
    env = _seal(keys, {"v": 1}, sender=sender)
    c = C.parse(env)
    hdr = dict(c.header)
    hdr["r"] = [{"d": devs[0][0], "w": c.header["r"][1]["w"]}]
    bad = C.build(c.kind, canonical_json(hdr), c.body, agent_seed)
    with pytest.raises(C.ContainerError):
        _open(keys, bad, replay=guard)
    assert _open(keys, env, replay=guard).payload == {"v": 1}


def test_zip_bomb_and_limits(keys):
    agent_seed, _, devs = keys
    bomb = C.pad_bytes(C.KIND_SNAPSHOT, zlib.compress(b"{" + b" " * (3 * 1024 * 1024) + b"}", 9))
    env = C.seal(C.KIND_SNAPSHOT, b"", sid="aTEST", sign_seed=agent_seed, epoch="00" * 8, counter=0,
                 ts=int(time.time() * 1000), recipients=[C.Recipient(devs[0][0], devs[0][2])], dlv=1, padded=bomb).envelope
    with pytest.raises(C.ContainerError, match="over limit"):
        _open(keys, env)


def test_unknown_version_and_kind(keys):
    env = _seal(keys, {"v": 1})
    with pytest.raises(C.ContainerError, match="unsupported version"):
        C.parse(env[:4] + b"\x09" + env[5:])
    with pytest.raises(C.ContainerError, match="unknown kind"):
        C.parse(env[:5] + b"\x00" + env[6:])
    with pytest.raises(C.ContainerError, match="unexpected kind"):
        _open(keys, C.build_plain(C.KIND_CARD, {"v": 1}, sid="x", sign_seed=keys[0], epoch="00" * 8, counter=0, ts=1))


@pytest.mark.parametrize("header", [b"[]", b'{"sid":"x"}', b'{"sid":"x","e":"XYZ","c":0,"ts":1}',
                                    b'{"sid":"x","e":"0000000000000000","c":-1,"ts":1}',
                                    b'{"sid":"x","e":"0000000000000000","c":true,"ts":1}',
                                    b'{"sid":"x","sid":"y","e":"0000000000000000","c":0,"ts":1}',
                                    b'{"sid":"x","e":"0000000000000000","c":0,"ts":NaN}', b"\xff\xfe"])
def test_bad_headers(header):
    seed, _ = K.ed25519_generate()
    with pytest.raises(C.ContainerError):
        C.parse(C.build(C.KIND_ALERT, header, b"", seed))


def test_header_length_extremes():
    seed, _ = K.ed25519_generate()
    data = C.build(C.KIND_UNPAIR, {"sid": "x", "e": "0" * 16, "c": 0, "ts": 1}, b"", seed)
    for hlen in (0, 1, 0xFFFF):
        forged = data[:6] + struct.pack(">H", hlen) + data[8:]
        with pytest.raises(C.ContainerError):
            C.parse(forged)
    with pytest.raises(C.ContainerError, match="too large"):
        C.parse(data, max_size=10)


def test_fuzz_parser_random_bytes():
    rnd = random.Random(1234)
    for _ in range(5000):
        blob = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 200)))
        if rnd.random() < 0.5:
            blob = b"SHS1\x01" + bytes([rnd.randint(0, 9)]) + blob
        try:
            C.parse(blob)
        except C.ContainerError:
            continue


def test_fuzz_mutations_never_accepted(keys):
    """10k single/multi-byte mutations and truncations of a valid envelope: rejected cleanly."""
    env = _seal(keys, {"v": 1, "it": [{"t": "disk_full"}]})
    rnd = random.Random(99)
    accepted = 0
    for i in range(10_000):
        data = bytearray(env)
        op = i % 4
        if op == 0:
            pos = rnd.randrange(len(data))
            data[pos] ^= 1 << rnd.randrange(8)
        elif op == 1:
            data = data[: rnd.randrange(len(data))]
        elif op == 2:
            pos = rnd.randrange(len(data))
            data[pos : pos + 1] = os.urandom(rnd.randint(0, 3))
        else:
            for _ in range(rnd.randint(2, 6)):
                data[rnd.randrange(len(data))] = rnd.getrandbits(8)
        if bytes(data) == env:
            continue
        try:
            _open(keys, bytes(data))
            accepted += 1
        except C.ContainerError:
            pass
    assert accepted == 0


def test_bundle_tampering_rejected():
    from tools.fake_manager import FakeTeam

    team = FakeTeam()
    good = team.bundle()
    assert P.verify_bundle(good).team_id == team.team_id
    other = FakeTeam()
    # bundle signed by a device that is not on the (owner-signed) list
    c = C.parse(good)
    body = c.body.replace(b"", b"")
    forged = C.build(C.KIND_BUNDLE, c.header_bytes, body, other.devices[0].sign_seed)
    with pytest.raises(P.PairingError):
        P.verify_bundle(forged)
    # device list signed by somebody else than the owner named in the bundle
    import json as _json

    from custom_components.smarthome_serwis.protocol.encoding import b64d, b64e

    obj = _json.loads(c.body)
    obj["dl"] = b64e(other.dl_bytes())
    forged = C.build(C.KIND_BUNDLE, c.header_bytes, canonical_json(obj), team.devices[0].sign_seed)
    with pytest.raises(P.PairingError):
        P.verify_bundle(forged)
    # owner key replaced but team_id kept
    obj = _json.loads(c.body)
    obj["owner_sign_pub"] = b64e(other.owner_pub)
    forged = C.build(C.KIND_BUNDLE, c.header_bytes, canonical_json(obj), team.devices[0].sign_seed)
    with pytest.raises(P.PairingError):
        P.verify_bundle(forged)
    assert b64d(_json.loads(c.body)["nonce_m"])
