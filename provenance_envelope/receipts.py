"""Verifiable receipts: third-party-checkable signed audit records.

Absorbed design (attribution in README): IETF draft-saihm-memory-protocol-03
writes a signed receipt to a public append-only log for every state change,
so that any third party can verify authenticity from the receipt itself,
without joining the operating system. This module ports that capability to
the envelope world:

- Every receipt is self-contained: it carries the envelope, the signer's
  public key and an Ed25519 signature. A third party needs nothing but the
  receipt to verify it.
- receipt_id is a deterministic handle: sha256 over the canonical
  (envelope, signer) pair, recomputable by anyone.
- Receipt logs are append-only JSONL, replayable and independently
  verifiable entry by entry.
"""

from __future__ import annotations

import hashlib
import json
import os

from . import ed25519

RECEIPT_VERSION = 1


class ReceiptError(Exception):
    """Receipt structure is invalid."""


def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def generate_keypair():
    """Return (secret_key_hex, public_key_hex)."""
    secret = ed25519.generate_secret()
    public = ed25519.public_from_secret(secret)
    return secret.hex(), public.hex()


def receipt_id_for(envelope: dict, signer_public_hex: str) -> str:
    """Deterministic receipt id: sha256 over canonical (envelope, signer)."""
    return hashlib.sha256(
        _canonical({"envelope": envelope, "signer": signer_public_hex})
    ).hexdigest()


def make_receipt(envelope: dict, secret_key_hex: str) -> dict:
    """Sign an envelope into a self-contained verifiable receipt."""
    if not isinstance(envelope, dict) or "payload_sha256" not in envelope:
        raise ReceiptError("envelope must be a dict with payload_sha256")
    secret = bytes.fromhex(secret_key_hex)
    public_hex = ed25519.public_from_secret(secret).hex()
    rid = receipt_id_for(envelope, public_hex)
    message = _canonical({
        "receipt_version": RECEIPT_VERSION,
        "receipt_id": rid,
        "envelope": envelope,
    })
    signature = ed25519.sign(secret, message).hex()
    return {
        "receipt_version": RECEIPT_VERSION,
        "receipt_id": rid,
        "envelope": envelope,
        "signer": public_hex,
        "signature": signature,
    }


def verify_receipt(receipt: dict) -> str:
    """Third-party verification. Returns PASS / FAIL.

    Requires nothing but the receipt: recomputes the id, checks the
    signature against the embedded signer key.
    """
    if not isinstance(receipt, dict):
        return "FAIL"
    if receipt.get("receipt_version") != RECEIPT_VERSION:
        return "FAIL"
    envelope = receipt.get("envelope")
    signer = receipt.get("signer")
    signature = receipt.get("signature")
    if not isinstance(envelope, dict) or not isinstance(signer, str):
        return "FAIL"
    if not isinstance(signature, str):
        return "FAIL"
    try:
        rid = receipt_id_for(envelope, signer)
    except (TypeError, ValueError):
        return "FAIL"
    if receipt.get("receipt_id") != rid:
        return "FAIL"
    message = _canonical({
        "receipt_version": RECEIPT_VERSION,
        "receipt_id": rid,
        "envelope": envelope,
    })
    try:
        ok = ed25519.verify(bytes.fromhex(signer), message,
                            bytes.fromhex(signature))
    except (ValueError, TypeError):
        return "FAIL"
    return "PASS" if ok else "FAIL"


def receipt_log_append(envelope: dict, secret_key_hex: str,
                       log_path: str) -> dict:
    """Sign and append a receipt to an append-only JSONL receipt log."""
    receipt = make_receipt(envelope, secret_key_hex)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")
    return receipt


def verify_receipt_log(log_path: str) -> dict:
    """Replay a receipt log, verifying every signature independently."""
    report = {"receipts": 0, "invalid": [], "verdict": "PASS"}
    if not os.path.exists(log_path):
        report["verdict"] = "FAIL"
        report["invalid"].append({"line": 0, "reason": "log not found"})
        return report
    with open(log_path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            report["receipts"] += 1
            try:
                receipt = json.loads(line)
            except ValueError:
                report["invalid"].append({"line": lineno,
                                          "reason": "not JSON"})
                report["verdict"] = "FAIL"
                continue
            if verify_receipt(receipt) != "PASS":
                report["invalid"].append({"line": lineno,
                                          "reason": "signature or id mismatch"})
                report["verdict"] = "FAIL"
    return report
