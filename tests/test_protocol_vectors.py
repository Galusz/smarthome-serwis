"""Every byte of the protocol test vectors (tests/fixtures/test-vectors.json) must be reproduced (shared with Dart)."""

from __future__ import annotations

import json
import zlib
from pathlib import Path

import pytest

from custom_components.smarthome_serwis.protocol import container as C
from custom_components.smarthome_serwis.protocol import crypto as K
from custom_components.smarthome_serwis.protocol import pairing as P
from custom_components.smarthome_serwis.protocol.encoding import b64d, b64e, canonical_json, crockford32_encode, lp
from custom_components.smarthome_serwis.protocol.replay import ReplayGuard

_MONO = Path(__file__).parents[2] / "protocol"
_FILE = _MONO / "test-vectors.json" if (_MONO / "test-vectors.json").exists() else Path(__file__).parent / "fixtures" / "test-vectors.json"
VECTORS = json.loads(_FILE.read_text(encoding="utf-8"))
H = bytes.fromhex


class Scripted:
    def __init__(self, values):
        self.values = list(values)

    def __call__(self, n):
        v = self.values.pop(0)
        assert len(v) == n
        return v


def test_vectors_file_is_current():
    import subprocess
    import sys

    gen = _MONO / "generate_vectors.py"
    if not gen.exists():
        pytest.skip("generator lives in the app monorepo")
    res = subprocess.run([sys.executable, str(gen), "--check"], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_encodings():
    for case in VECTORS["encoding"]["base64url"]:
        assert b64e(H(case["bytes_hex"])) == case["text"]
        assert b64d(case["text"]) == H(case["bytes_hex"])
    for case in VECTORS["encoding"]["crockford32"]:
        assert crockford32_encode(H(case["bytes_hex"])) == case["text"]
    assert lp(H(VECTORS["encoding"]["lp"]["input_hex"])).hex() == VECTORS["encoding"]["lp"]["output_hex"]


@pytest.mark.parametrize("bad", ["a+b", "ab==", "a/b", "ab c", "AB"])
def test_b64_rejects_non_canonical(bad):
    with pytest.raises(ValueError):
        b64d(bad)


def test_team_keys_and_recovery_code():
    t = VECTORS["team"]
    s = H(t["recovery_seed_hex"])
    assert K.owner_sign_seed(s).hex() == t["owner_sign_seed_hex"]
    assert K.ed25519_public(H(t["owner_sign_seed_hex"])).hex() == t["owner_sign_pub_hex"]
    assert K.team_id_from_owner(H(t["owner_sign_pub_hex"])) == t["team_id"]
    assert K.team_key(s).hex() == t["team_key_hex"]
    assert K.recovery_code_encode(s) == t["recovery_code"]
    for ok in t["recovery_code_accepts"]:
        assert K.recovery_code_decode(ok) == s
    for bad in t["recovery_code_rejects"]:
        with pytest.raises(K.RecoveryCodeError):
            K.recovery_code_decode(bad)
    assert K.short_fingerprint(H(t["owner_sign_pub_hex"])) == t["fingerprint"]


def test_recovery_code_aliases():
    code = VECTORS["team"]["recovery_code"]
    seed = H(VECTORS["team"]["recovery_seed_hex"])
    aliased = code.replace("0", "O").replace("1", "I")
    assert K.recovery_code_decode(aliased) == seed


def test_ids():
    for d in VECTORS["ids"]["devices"]:
        assert K.ed25519_public(H(d["sign_seed_hex"])).hex() == d["sign_pub_hex"]
        assert K.x25519_public(H(d["enc_priv_hex"])).hex() == d["enc_pub_hex"]
        assert K.dev_id_from_sign_pub(H(d["sign_pub_hex"])) == d["dev_id"]
        assert len(d["dev_id"]) == 17
    a = VECTORS["ids"]["agent"]
    assert K.agent_id_from_sign_pub(H(a["sign_pub_hex"])) == a["agent_id"]


def _devices():
    return [
        P.TeamDevice(d["dev_id"], H(d["enc_pub_hex"]), H(d["sign_pub_hex"]), 1764400000000 + i)
        for i, d in enumerate(VECTORS["ids"]["devices"])
    ]


def test_documents_byte_exact():
    t, docs = VECTORS["team"], VECTORS["documents"]
    epoch = bytes.fromhex(docs["device_list"]["container_hex"])  # re-derive by rebuilding
    owner_seed = H(t["owner_sign_seed_hex"])
    dl = C.parse(epoch)
    rebuilt = P.build_device_list(owner_seed=owner_seed, version=5, issued=1764491234000, devices=_devices(),
                                  epoch=dl.header["e"], counter=0, ts=1764491234000)
    assert rebuilt.hex() == docs["device_list"]["container_hex"]
    dev0 = H(VECTORS["ids"]["devices"][0]["sign_seed_hex"])
    card = P.build_card(docs["card"]["body"], dev_seed=dev0, epoch=dl.header["e"], counter=1, ts=1764491235000)
    assert card.hex() == docs["card"]["container_hex"]
    bundle = P.build_bundle(dev_seed=dev0, owner_sign_pub=H(t["owner_sign_pub_hex"]), dl_bytes=rebuilt, card_bytes=card,
                            nonce_m=H(docs["bundle"]["nonce_m_hex"]), epoch=dl.header["e"], counter=2, ts=1764491236000)
    assert bundle.hex() == docs["bundle"]["container_hex"]
    parsed = P.verify_bundle(bundle)
    assert parsed.team_id == t["team_id"] and parsed.card.company == "Marek Elektro" and parsed.card.care == "premium"


def test_pairing_vector():
    p = VECTORS["pairing"]
    pub, nonce = H(p["agent_sign_pub_hex"]), H(p["nonce_a_hex"])
    assert P.make_commit(pub, nonce).hex() == p["commit_hex"]
    t = P.transcript(p["session_id"], p["code"], pub, nonce, H(p["bundle_hex"]))
    assert t.hex() == p["transcript_hex"]
    assert K.hkdf_sha256(t, P.SAS_SALT, P.SAS_INFO, 8).hex() == p["sas_hkdf_hex"]
    assert P.sas_number(t) == p["sas_number"]
    assert P.format_sas(p["sas_number"]) == p["sas_display"]
    assert P.confirm_message(t).hex() == p["confirm_message_hex"]
    agent_seed = H(VECTORS["ids"]["agent"]["sign_seed_hex"])
    assert P.sign_confirm(agent_seed, t).hex() == p["agent_confirm_sig_hex"]
    assert P.verify_confirm(pub, t, H(p["agent_confirm_sig_hex"]))
    dev0 = VECTORS["ids"]["devices"][0]
    assert P.verify_confirm(H(dev0["sign_pub_hex"]), t, H(p["manager_confirm_sig_hex"]))


def test_recover_vector():
    r = VECTORS["recover"]
    msg = P.recover_message(r["team_id"], r["uid"], H(r["server_nonce_hex"]))
    assert msg.hex() == r["message_hex"]
    assert K.ed25519_verify(H(VECTORS["team"]["owner_sign_pub_hex"]), msg, H(r["sig_hex"]))


@pytest.mark.parametrize("idx", [0, 1])
def test_envelopes_byte_exact(idx):
    e = VECTORS["envelopes"][idx]
    agent_seed = H(VECTORS["ids"]["agent"]["sign_seed_hex"])
    payload_json = e["payload_json_utf8"].encode()
    assert canonical_json(e["payload"]) == payload_json
    assert zlib.decompress(H(e["zlib_hex"])) == payload_json
    assert C.pad_bytes(e["kind"], H(e["zlib_hex"])).hex() == e["padded_hex"]
    ri = e["random_inputs_hex"]
    rng = Scripted([H(ri["K"]), H(ri["nonce"]), H(ri["eph_priv"])])
    recips = [C.Recipient(d["dev_id"], H(d["enc_pub_hex"])) for d in VECTORS["ids"]["devices"]]
    trace = C.seal(e["kind"], payload_json, sid=e["sid"], sign_seed=agent_seed, epoch=e["epoch"], counter=e["counter"],
                   ts=e["ts"], recipients=recips, dlv=e["dlv"], rng=rng, padded=H(e["padded_hex"]))
    assert trace.header_bytes.decode() == e["header_utf8"]
    assert trace.envelope.hex() == e["envelope_hex"]
    parsed = C.parse(trace.envelope)
    assert parsed.aad.hex() == e["aad_hex"] and parsed.body.hex() == e["body_hex"] and parsed.sig.hex() == e["sig_hex"]
    for w, d in zip(e["wraps"], VECTORS["ids"]["devices"], strict=True):
        assert K.x25519_shared(H(ri["eph_priv"]), H(d["enc_pub_hex"])).hex() == w["shared_hex"]
        # receiver side computes the same shared secret
        assert K.x25519_shared(H(d["enc_priv_hex"]), H(e["eph_pub_hex"])).hex() == w["shared_hex"]
        assert C.unwrap_key(H(d["enc_priv_hex"]), H(d["enc_pub_hex"]), d["dev_id"], H(e["eph_pub_hex"]), e["sid"], e["kind"],
                            H(w["w_hex"])) == H(ri["K"])
        opened = C.open_envelope(trace.envelope, my_dev_id=d["dev_id"], my_enc_priv=H(d["enc_priv_hex"]),
                                 signer_lookup=lambda sid: H(VECTORS["ids"]["agent"]["sign_pub_hex"]), now_ms=e["ts"] + 1)
        assert opened.payload == e["payload"]


def test_kv_grant_unpair_vectors():
    dev = VECTORS["ids"]["devices"]
    signer = {dev[0]["dev_id"]: H(dev[0]["sign_pub_hex"])}
    kv = VECTORS["kv"]
    opened = C.open_team(H(kv["envelope_hex"]), team_key=H(kv["team_key_hex"]), signer_lookup=signer.get, now_ms=1764491300000)
    assert opened.payload == kv["payload"]
    assert C.compress_and_pad(C.KIND_KV, canonical_json(kv["payload"])).hex() == kv["padded_hex"]
    g = VECTORS["grant"]
    opened = C.open_envelope(H(g["envelope_hex"]), my_dev_id=dev[1]["dev_id"], my_enc_priv=H(dev[1]["enc_priv_hex"]),
                             signer_lookup=signer.get, now_ms=1764491300000)
    assert b64d(opened.payload["team_key"]) == H(VECTORS["team"]["team_key_hex"])
    # the other device is not a recipient of the grant
    with pytest.raises(C.ContainerError, match="not a recipient"):
        C.open_envelope(H(g["envelope_hex"]), my_dev_id=dev[0]["dev_id"], my_enc_priv=H(dev[0]["enc_priv_hex"]),
                        signer_lookup=signer.get, now_ms=1764491300000)
    c, body = C.open_plain(H(VECTORS["unpair"]["envelope_hex"]), kind=C.KIND_UNPAIR,
                           public=H(VECTORS["ids"]["agent"]["sign_pub_hex"]))
    assert body is None and c.sid == VECTORS["ids"]["agent"]["agent_id"]


@pytest.mark.parametrize("case", VECTORS["negative"]["cases"], ids=lambda c: c["name"])
def test_negative_vectors(case):
    dev = VECTORS["ids"]["devices"][0]
    with pytest.raises(C.ContainerError, match=case["error"]):
        C.open_envelope(H(case["envelope_hex"]), my_dev_id=dev["dev_id"], my_enc_priv=H(dev["enc_priv_hex"]),
                        signer_lookup=lambda sid: H(VECTORS["ids"]["agent"]["sign_pub_hex"]),
                        now_ms=VECTORS["negative"]["receiver"]["now_ms"], replay=ReplayGuard())


def test_replay_vector_sequence():
    g = ReplayGuard()
    for step in VECTORS["replay"]["steps"]:
        try:
            g.accept(step["sid"], step["e"], step["c"], step["ts"], step["now"])
            ok = True
        except ValueError:
            ok = False
        assert ok == step["accept"], step["desc"]


def test_offline_token_vector():
    o = VECTORS["offline_token"]
    kid, payload, sig = o["token"].split(".")
    assert f"{kid}.{payload}" == o["signing_input"]
    assert K.ed25519_verify(H(o["sign_pub_hex"]), o["signing_input"].encode(), b64d(sig))
    assert json.loads(b64d(payload)) == o["payload"]


def test_device_reg_vector():
    r = VECTORS["device_reg"]
    msg = P.device_reg_message(r["uid"])
    assert msg.hex() == r["message_hex"]
    assert msg == b"shs/v1/device-reg" + len(r["uid"].encode()).to_bytes(2, "big") + r["uid"].encode()
    seed_hex = next(d["sign_seed_hex"] for d in VECTORS["ids"]["devices"] if d["dev_id"] == r["dev_id"])
    assert P.sign_device_reg(H(seed_hex), r["uid"]).hex() == r["sig_hex"]
    assert K.ed25519_verify(H(r["sign_pub_hex"]), msg, H(r["sig_hex"]))
    assert not K.ed25519_verify(H(r["sign_pub_hex"]), P.device_reg_message(r["other_uid"]), H(r["sig_hex"]))
