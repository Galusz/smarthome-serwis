"""A malicious relay cannot win the commit-reveal + SAS pairing (SPEC 5.5)."""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.protocol import pairing as P
from custom_components.smarthome_serwis.protocol.encoding import lp
from tools.fake_manager import FakeTeam

SESSION, CODE = "ps_test", "123456"


def test_honest_run_matches():
    team = FakeTeam()
    a = P.AgentPairingSecrets.generate()
    bundle = team.bundle()
    assert P.check_commit(a.commit, a.agent_sign_pub, a.nonce_a)
    t_agent = P.transcript(SESSION, CODE, a.agent_sign_pub, a.nonce_a, bundle)
    t_manager = P.transcript(SESSION, CODE, a.agent_sign_pub, a.nonce_a, bundle)
    assert P.sas_number(t_agent) == P.sas_number(t_manager)


def test_relay_swaps_agent_key_commit_fails():
    a = P.AgentPairingSecrets.generate()
    evil = P.AgentPairingSecrets.generate()
    # relay forwards the real commit but reveals its own key: Manager's commit check fails
    assert not P.check_commit(a.commit, evil.agent_sign_pub, evil.nonce_a)
    assert not P.check_commit(a.commit, evil.agent_sign_pub, a.nonce_a)


def _fast_sas(t: bytes) -> int:
    """HKDF-SHA256(ikm=T, salt, info, L=8) with hashlib/hmac only (fast inner loop)."""
    prk = hmac.new(P.SAS_SALT, t, hashlib.sha256).digest()
    okm = hmac.new(prk, P.SAS_INFO + b"\x01", hashlib.sha256).digest()[:8]
    return int.from_bytes(okm, "big") % 1_000_000


def test_fast_sas_matches_reference():
    t = os.urandom(32)
    assert _fast_sas(t) == P.sas_number(t)


def test_relay_full_mitm_grinding_1e6():
    """The relay substitutes both sides. It must commit (toward M) before it sees nonce_m and
    send its fake bundle (toward A) before it sees nonce_a. We let it grind 10^6 nonces after
    the fact: even when one collides with the agent's SAS (~1 expected), that nonce does not
    match the commitment it already gave M, so M aborts with a security error."""
    team = FakeTeam()
    a = P.AgentPairingSecrets.generate()
    fake_bundle_for_agent = FakeTeam().bundle()  # fixed before nonce_a is revealed
    sas_agent = P.sas_number(P.transcript(SESSION, CODE, a.agent_sign_pub, a.nonce_a, fake_bundle_for_agent))

    evil = P.AgentPairingSecrets.generate()  # commitment sent to M at join time
    real_bundle = team.bundle()
    prefix = (P.TRANSCRIPT_PREFIX + lp(SESSION.encode()) + lp(CODE.encode()) + lp(evil.agent_sign_pub)
              + struct.pack(">H", 32))
    suffix = lp(real_bundle)
    collisions = []
    seed = os.urandom(16)
    for i in range(1_000_000):
        nonce = hashlib.sha256(seed + i.to_bytes(4, "big")).digest()
        if _fast_sas(hashlib.sha256(prefix + nonce + suffix).digest()) == sas_agent:
            collisions.append(nonce)
    assert len(collisions) <= 8  # binomial(1e6, 1e-6): P(> 8) is negligible
    for nonce in collisions:
        assert not P.check_commit(evil.commit, evil.agent_sign_pub, nonce)
    # the only nonce it may reveal gives an unrelated SAS (1e-6 chance of a match)
    honest_for_m = P.sas_number(P.transcript(SESSION, CODE, evil.agent_sign_pub, evil.nonce_a, real_bundle))
    assert honest_for_m == _fast_sas(hashlib.sha256(prefix + evil.nonce_a + suffix).digest())


def test_sas_covers_every_input():
    team = FakeTeam()
    a = P.AgentPairingSecrets.generate()
    bundle = team.bundle()
    base = P.sas_number(P.transcript(SESSION, CODE, a.agent_sign_pub, a.nonce_a, bundle))
    variants = [
        P.transcript("ps_other", CODE, a.agent_sign_pub, a.nonce_a, bundle),
        P.transcript(SESSION, "654321", a.agent_sign_pub, a.nonce_a, bundle),
        P.transcript(SESSION, CODE, K.ed25519_generate()[1], a.nonce_a, bundle),
        P.transcript(SESSION, CODE, a.agent_sign_pub, os.urandom(32), bundle),
        P.transcript(SESSION, CODE, a.agent_sign_pub, a.nonce_a, team.bundle()),  # new nonce_m
    ]
    assert sum(P.sas_number(t) == base for t in variants) == 0  # (1e-6 flake chance per entry)


def test_length_prefix_prevents_field_shifting():
    pub, nonce = os.urandom(32), os.urandom(32)
    assert P.transcript("ab", "c", pub, nonce, b"x") != P.transcript("a", "bc", pub, nonce, b"x")
