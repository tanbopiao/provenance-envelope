"""pytest suite for provenance-envelope (complements built-in selftest)."""

import json
import os
import subprocess
import sys

import pytest

from provenance_envelope import (
    GENESIS,
    SensitivePayloadError,
    chain_append,
    create_envelope,
    fingerprint,
    scan_sensitive,
    verify,
    verify_chain,
)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_roundtrip():
    env = create_envelope("payload-1", source_id="t")
    assert verify("payload-1", env) == "PASS"
    assert verify("payload-2", env) == "FAIL"


def test_dict_canonical():
    env = create_envelope({"x": 1, "y": [1, 2]})
    assert verify({"y": [1, 2], "x": 1}, env) == "PASS"


def test_fingerprint_stable():
    assert fingerprint("abc") == fingerprint("abc")
    assert fingerprint("abc") != fingerprint("abd")


def test_bad_auth_level():
    with pytest.raises(Exception):
        create_envelope("x", authorization_level="secret")


def test_gate_mobile():
    with pytest.raises(SensitivePayloadError) as e:
        create_envelope("call 13912345678")
    assert "cn_mobile" in e.value.categories


def test_gate_id_card():
    with pytest.raises(SensitivePayloadError) as e:
        create_envelope("11010119900307777X")
    assert "cn_id_card" in e.value.categories


def test_gate_api_key():
    with pytest.raises(SensitivePayloadError):
        create_envelope("token sk-abcdefghijklmnopqrstuvwxyz")


def test_gate_private_key():
    with pytest.raises(SensitivePayloadError):
        create_envelope("-----BEGIN EC PRIVATE KEY-----")


def test_gate_bank_card_luhn():
    # 4111111111111111 passes Luhn -> refused
    assert "bank_card" in scan_sensitive("4111111111111111")
    # random 16 digits failing Luhn -> clean
    assert scan_sensitive("1234567812345678") == []


def test_clean_digits_ok():
    env = create_envelope("order 12345 total 67.89")
    assert verify("order 12345 total 67.89", env) == "PASS"


def test_chain_and_fork(tmp_path):
    led = str(tmp_path / "ledger.jsonl")
    chain_append("a", led, source_id="t")
    chain_append("b", led, source_id="t")
    rep = verify_chain(led)
    assert rep["verdict"] == "PASS"
    assert rep["entries"] == 2
    # inject a fork
    fork = create_envelope("fork", prev_hash=GENESIS)
    with open(led, "a", encoding="utf-8") as f:
        f.write(json.dumps(fork, sort_keys=True) + "\n")
    rep2 = verify_chain(led)
    assert rep2["verdict"] == "FORK"
    assert len(rep2["breakpoints"]) == 1


def test_verify_chain_missing(tmp_path):
    rep = verify_chain(str(tmp_path / "none.jsonl"))
    assert rep["verdict"] == "FAIL"


def test_cli_create_verify(tmp_path):
    env_file = tmp_path / "env.json"
    payload = b"cli payload"
    r1 = subprocess.run(
        [sys.executable, "-m", "provenance_envelope", "create", "--source", "t"],
        input=payload, capture_output=True,
    )
    assert r1.returncode == 0
    env_file.write_bytes(r1.stdout)
    r2 = subprocess.run(
        [sys.executable, "-m", "provenance_envelope", "verify",
         "--envelope", str(env_file)],
        input=payload, capture_output=True,
    )
    assert r2.returncode == 0
    assert b"PASS" in r2.stdout


def test_cli_refused(tmp_path):
    r = subprocess.run(
        [sys.executable, "-m", "provenance_envelope", "create"],
        input=b"call 13912345678", capture_output=True,
    )
    assert r.returncode == 2
    assert b"REFUSED" in r.stderr


def test_cli_selftest():
    r = subprocess.run(
        [sys.executable, "-m", "provenance_envelope", "selftest"],
        capture_output=True,
    )
    assert r.returncode == 0


# ---------------------------------------------------------------------------
# 0.2.0 verifiable receipts
# ---------------------------------------------------------------------------

from provenance_envelope import (
    generate_keypair,
    make_receipt,
    receipt_id_for,
    receipt_log_append,
    verify_receipt,
    verify_receipt_log,
)


def test_receipt_roundtrip():
    sk, pk = generate_keypair()
    env = create_envelope("receipt-payload", source_id="t")
    r = make_receipt(env, sk)
    assert verify_receipt(r) == "PASS"


def test_receipt_tamper():
    sk, _pk = generate_keypair()
    env = create_envelope("receipt-payload", source_id="t")
    r = make_receipt(env, sk)
    r["envelope"] = dict(r["envelope"])
    r["envelope"]["note"] = "tampered"
    assert verify_receipt(r) == "FAIL"


def test_receipt_id_deterministic():
    sk, _pk = generate_keypair()
    env = create_envelope("x", source_id="t")
    r = make_receipt(env, sk)
    assert receipt_id_for(r["envelope"], r["signer"]) == r["receipt_id"]


def test_receipt_wrong_signer():
    sk1, pk1 = generate_keypair()
    sk2, _pk2 = generate_keypair()
    env = create_envelope("x", source_id="t")
    r = make_receipt(env, sk2)
    r["signer"] = pk1
    assert verify_receipt(r) == "FAIL"


def test_receipt_log(tmp_path):
    sk, _pk = generate_keypair()
    log = str(tmp_path / "receipts.jsonl")
    env_a = create_envelope("a", source_id="t")
    env_b = create_envelope("b", source_id="t")
    receipt_log_append(env_a, sk, log)
    receipt_log_append(env_b, sk, log)
    rep = verify_receipt_log(log)
    assert rep["verdict"] == "PASS" and rep["receipts"] == 2
    with open(log, "a", encoding="utf-8") as f:
        f.write('{"forged": true}\n')
    rep2 = verify_receipt_log(log)
    assert rep2["verdict"] == "FAIL" and len(rep2["invalid"]) == 1
