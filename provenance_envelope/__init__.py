"""provenance-envelope: Context Provenance Envelope reference implementation.

Any agent delivering context can attach an envelope: source fingerprint
(sha256), chained prev pointer, timestamp and authorization level. The
receiver verifies integrity offline, without contacting the sender.

Design lineage (see README for full attribution):
- Chained append-only ledger with prev pointers and "single-entry
  self-consistency" verification: internal shared-brain ledger practice.
- Fail-closed sensitive gate (phone / ID / bank card / credentials never
  enter an envelope): internal zifu memory plugin practice.
- Direction aligned with W3C AI Agent Memory Interoperability CG charter
  v1.1 (2026-11-23) and IETF draft-saihm-memory-protocol-03; this package
  implements capabilities outside their normative scope and is NOT an
  official component of either.
- Verifiable receipts (0.2.0): third-party-checkable signed audit records,
  an absorbed design from IETF draft-saihm-memory-protocol-03's public
  receipt log. Every receipt is self-contained (envelope + signer key +
  Ed25519 signature); a third party verifies from the receipt alone,
  without joining the operating system. See receipts.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

from .receipts import (
    RECEIPT_VERSION,
    ReceiptError,
    generate_keypair,
    make_receipt,
    receipt_id_for,
    receipt_log_append,
    verify_receipt,
    verify_receipt_log,
)

VERSION = "0.2.0"
ENVELOPE_VERSION = 1
ALGORITHM = "sha256"
GENESIS = "0" * 64

AUTH_LEVELS = ("public", "internal", "sensitive")


class EnvelopeError(Exception):
    """Base error for envelope operations."""


class SensitivePayloadError(EnvelopeError):
    """Fail-closed gate: payload matched a sensitive pattern and was refused."""

    def __init__(self, categories):
        self.categories = list(categories)
        super().__init__(
            "fail-closed sensitive gate refused payload: " + ", ".join(self.categories)
        )


class LedgerFormatError(EnvelopeError):
    """Ledger line is not a valid envelope record."""


# ---------------------------------------------------------------------------
# Fail-closed sensitive gate (pattern level, documented as such)
# ---------------------------------------------------------------------------

_PATTERNS = [
    ("cn_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("cn_id_card", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("api_key_token", re.compile(
        r"(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}"
        r"|AKIA[0-9A-Z]{16})"
    )),
]


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan_sensitive(text: str) -> list:
    """Return list of matched sensitive categories (empty means clean)."""
    hits = []
    for name, pat in _PATTERNS:
        if pat.search(text):
            hits.append(name)
    # bank card: 13-19 digits with Luhn checksum to cut false positives
    for m in re.finditer(r"(?<!\d)\d{13,19}(?!\d)", text):
        if _luhn_ok(m.group(0)):
            hits.append("bank_card")
            break
    return hits


# ---------------------------------------------------------------------------
# Envelope core
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _payload_bytes(payload) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    if isinstance(payload, (dict, list)):
        return json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    raise EnvelopeError("payload must be bytes, str, dict or list")


def fingerprint(payload) -> str:
    return hashlib.sha256(_payload_bytes(payload)).hexdigest()


def create_envelope(
    payload,
    source_id: str = "unknown",
    authorization_level: str = "internal",
    prev_hash: str = GENESIS,
    note: str = "",
) -> dict:
    """Create an envelope for payload. Refuses sensitive payloads (fail-closed)."""
    if authorization_level not in AUTH_LEVELS:
        raise EnvelopeError(
            "authorization_level must be one of: " + ", ".join(AUTH_LEVELS)
        )
    raw = _payload_bytes(payload)
    hits = scan_sensitive(raw.decode("utf-8", errors="replace"))
    if hits:
        raise SensitivePayloadError(hits)
    env = {
        "envelope_version": ENVELOPE_VERSION,
        "algorithm": ALGORITHM,
        "payload_sha256": hashlib.sha256(raw).hexdigest(),
        "prev_hash": prev_hash,
        "timestamp": _now_iso(),
        "authorization_level": authorization_level,
        "source_id": source_id,
    }
    if note:
        env["note"] = note
    return env


def verify(payload, envelope: dict) -> str:
    """Offline verification. Returns PASS / FAIL."""
    if not isinstance(envelope, dict):
        return "FAIL"
    if envelope.get("algorithm") != ALGORITHM:
        return "FAIL"
    return "PASS" if envelope.get("payload_sha256") == fingerprint(payload) else "FAIL"


# ---------------------------------------------------------------------------
# Chained append-only ledger (JSONL)
# ---------------------------------------------------------------------------

def chain_append(payload, ledger_path: str, source_id: str = "unknown",
                 authorization_level: str = "internal", note: str = "") -> dict:
    """Append payload's envelope to a JSONL ledger, linking to the last entry."""
    prev = GENESIS
    if os.path.exists(ledger_path) and os.path.getsize(ledger_path) > 0:
        with open(ledger_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            # read last non-empty line
            f.seek(0)
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
        if lines:
            try:
                prev = json.loads(lines[-1].decode("utf-8"))["payload_sha256"]
            except (ValueError, KeyError, AttributeError):
                raise LedgerFormatError("last ledger line is not a valid envelope")
    env = create_envelope(payload, source_id=source_id,
                          authorization_level=authorization_level,
                          prev_hash=prev, note=note)
    with open(ledger_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(env, ensure_ascii=False, sort_keys=True) + "\n")
    return env


def verify_chain(ledger_path: str) -> dict:
    """Replay the ledger. Forks are recorded as breakpoints, never fatal.

    Structural checks per entry: valid JSON envelope, known algorithm,
    prev_hash linkage, monotonic timestamps. Payload hashes cannot be
    recomputed without payloads; use verify() for that.
    """
    report = {"entries": 0, "breakpoints": [], "errors": [], "verdict": "PASS"}
    if not os.path.exists(ledger_path):
        report["verdict"] = "FAIL"
        report["errors"].append("ledger not found: " + ledger_path)
        return report
    prev_hash = GENESIS
    prev_ts = ""
    with open(ledger_path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            report["entries"] += 1
            try:
                env = json.loads(line)
            except ValueError:
                report["errors"].append("line %d: not JSON" % lineno)
                report["verdict"] = "FAIL"
                continue
            if not isinstance(env, dict) or "payload_sha256" not in env:
                report["errors"].append("line %d: not an envelope" % lineno)
                report["verdict"] = "FAIL"
                continue
            if env.get("algorithm") != ALGORITHM:
                report["errors"].append("line %d: unknown algorithm" % lineno)
                report["verdict"] = "FAIL"
            if env.get("prev_hash") != prev_hash:
                report["breakpoints"].append({
                    "line": lineno, "expected_prev": prev_hash,
                    "found_prev": env.get("prev_hash"),
                })
                report["verdict"] = "FORK"
            ts = env.get("timestamp", "")
            if prev_ts and ts < prev_ts:
                report["errors"].append(
                    "line %d: timestamp goes backwards" % lineno
                )
                report["verdict"] = "FAIL"
            prev_ts = ts
            prev_hash = env.get("payload_sha256", prev_hash)
    return report


# ---------------------------------------------------------------------------
# Built-in selftest
# ---------------------------------------------------------------------------

def selftest() -> int:
    """Run built-in assertions. Returns number of failures (0 = all green)."""
    import tempfile

    failures = []

    def check(name, cond):
        if cond:
            print("ok -", name)
        else:
            failures.append(name)
            print("FAIL -", name)

    # 1. create + verify round trip
    env = create_envelope("hello world", source_id="selftest")
    check("create/verify PASS", verify("hello world", env) == "PASS")
    check("tamper FAIL", verify("hello worlD", env) == "FAIL")

    # 2. dict payload canonicalization
    env2 = create_envelope({"b": 1, "a": 2}, source_id="selftest")
    check("dict canonical PASS", verify({"a": 2, "b": 1}, env2) == "PASS")

    # 3. fail-closed sensitive gate
    for text, cat in [
        ("call 13812345678 now", "cn_mobile"),
        ("id 11010119900307777X", "cn_id_card"),
        ("card 4111111111111111", "bank_card"),
        ("key sk-abcdefghijklmnopqrst", "api_key_token"),
        ("-----BEGIN RSA PRIVATE KEY-----", "private_key_block"),
    ]:
        try:
            create_envelope(text)
            check("gate refuses " + cat, False)
        except SensitivePayloadError as e:
            check("gate refuses " + cat, cat in e.categories)

    # 4. clean payload with digits does not trip the gate
    check("clean digits pass", create_envelope("order 12345 ok") is not None)

    # 5. chain append + verify-chain
    with tempfile.TemporaryDirectory() as td:
        led = os.path.join(td, "ledger.jsonl")
        chain_append("first", led, source_id="selftest")
        chain_append("second", led, source_id="selftest")
        rep = verify_chain(led)
        check("chain PASS", rep["verdict"] == "PASS" and rep["entries"] == 2)

        # 6. fork detection: broken linkage recorded, not fatal
        with open(led, "a", encoding="utf-8") as f:
            fork = create_envelope("fork", source_id="selftest", prev_hash=GENESIS)
            f.write(json.dumps(fork, sort_keys=True) + "\n")
        rep2 = verify_chain(led)
        check("fork recorded", rep2["verdict"] == "FORK"
              and len(rep2["breakpoints"]) == 1)

        # 7. missing ledger
        rep3 = verify_chain(os.path.join(td, "nope.jsonl"))
        check("missing ledger FAIL", rep3["verdict"] == "FAIL")

    # 8. envelope field integrity
    check("envelope fields", env["prev_hash"] == GENESIS
          and env["envelope_version"] == ENVELOPE_VERSION
          and env["authorization_level"] == "internal")

    # 9. receipt: keypair + sign + third-party verify
    sk, pk = generate_keypair()
    receipt = make_receipt(env, sk)
    check("receipt verify PASS", verify_receipt(receipt) == "PASS")

    # 10. receipt tamper: envelope mutation breaks verification
    tampered = dict(receipt)
    tampered["envelope"] = dict(receipt["envelope"])
    tampered["envelope"]["note"] = "tampered"
    check("receipt tamper FAIL", verify_receipt(tampered) == "FAIL")

    # 11. receipt id is deterministic and recomputable
    check("receipt id recompute",
          receipt_id_for(receipt["envelope"], receipt["signer"])
          == receipt["receipt_id"])

    # 12. wrong key fails
    sk2, _pk2 = generate_keypair()
    bad = make_receipt(env, sk2)
    bad["signer"] = pk  # signature made with sk2, claimed signer pk
    check("receipt wrong signer FAIL", verify_receipt(bad) == "FAIL")

    # 13. receipt log replay
    with tempfile.TemporaryDirectory() as td:
        rlog = os.path.join(td, "receipts.jsonl")
        env_a = create_envelope("a", source_id="selftest")
        env_b = create_envelope("b", source_id="selftest")
        receipt_log_append(env_a, sk, rlog)
        receipt_log_append(env_b, sk, rlog)
        rep = verify_receipt_log(rlog)
        check("receipt log PASS", rep["verdict"] == "PASS"
              and rep["receipts"] == 2)
        with open(rlog, "a", encoding="utf-8") as f:
            f.write('{"broken": true}\n')
        rep2 = verify_receipt_log(rlog)
        check("receipt log catches forgery", rep2["verdict"] == "FAIL"
              and len(rep2["invalid"]) == 1)

    print("\n%d checks, %d failures" % (13 + 5, len(failures)))
    return len(failures)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _read_stdin_bytes() -> bytes:
    return sys.stdin.buffer.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="provenance-envelope",
        description="Context Provenance Envelope reference implementation",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="create envelope for stdin payload")
    p_create.add_argument("--source", default="unknown")
    p_create.add_argument("--auth", default="internal",
                          choices=list(AUTH_LEVELS))
    p_create.add_argument("--prev", default=GENESIS)
    p_create.add_argument("--note", default="")

    p_verify = sub.add_parser("verify", help="verify stdin payload against envelope")
    p_verify.add_argument("--envelope", required=True,
                          help="path to envelope JSON file")

    p_chain = sub.add_parser("chain", help="append stdin payload to ledger")
    p_chain.add_argument("--ledger", required=True)
    p_chain.add_argument("--source", default="unknown")
    p_chain.add_argument("--auth", default="internal", choices=list(AUTH_LEVELS))
    p_chain.add_argument("--note", default="")

    p_vchain = sub.add_parser("verify-chain", help="replay a ledger")
    p_vchain.add_argument("--ledger", required=True)

    p_keygen = sub.add_parser("keygen", help="generate an Ed25519 keypair")
    p_keygen.add_argument("--out-prefix", required=True,
                          help="writes <prefix>.secret.key (0600) and "
                               "<prefix>.public.key")

    p_receipt = sub.add_parser("receipt", help="sign an envelope into a receipt")
    p_receipt.add_argument("--envelope", required=True,
                           help="path to envelope JSON file")
    p_receipt.add_argument("--secret-key", required=True,
                           help="path to hex-encoded secret key file")
    p_receipt.add_argument("--log", default="",
                           help="optional receipt log to append to (JSONL)")

    p_vreceipt = sub.add_parser("verify-receipt",
                                help="third-party verify a receipt")
    p_vreceipt.add_argument("--receipt", required=True,
                            help="path to receipt JSON file")

    p_vrlog = sub.add_parser("verify-receipt-log", help="replay a receipt log")
    p_vrlog.add_argument("--log", required=True)

    sub.add_parser("selftest", help="run built-in assertions")

    args = ap.parse_args(argv)

    if args.cmd == "create":
        try:
            env = create_envelope(_read_stdin_bytes(), source_id=args.source,
                                  authorization_level=args.auth,
                                  prev_hash=args.prev, note=args.note)
        except SensitivePayloadError as e:
            print("REFUSED: %s" % e, file=sys.stderr)
            return 2
        print(json.dumps(env, ensure_ascii=False, sort_keys=True, indent=2))
        return 0

    if args.cmd == "verify":
        with open(args.envelope, "r", encoding="utf-8") as f:
            env = json.load(f)
        result = verify(_read_stdin_bytes(), env)
        print(result)
        return 0 if result == "PASS" else 1

    if args.cmd == "chain":
        try:
            env = chain_append(_read_stdin_bytes(), args.ledger,
                               source_id=args.source,
                               authorization_level=args.auth, note=args.note)
        except SensitivePayloadError as e:
            print("REFUSED: %s" % e, file=sys.stderr)
            return 2
        print(json.dumps(env, ensure_ascii=False, sort_keys=True))
        return 0

    if args.cmd == "verify-chain":
        rep = verify_chain(args.ledger)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep["verdict"] in ("PASS", "FORK") else 1

    if args.cmd == "keygen":
        sk, pk = generate_keypair()
        with open(args.out_prefix + ".secret.key", "w", encoding="utf-8") as f:
            f.write(sk + "\n")
        os.chmod(args.out_prefix + ".secret.key", 0o600)
        with open(args.out_prefix + ".public.key", "w", encoding="utf-8") as f:
            f.write(pk + "\n")
        print("public key: " + pk)
        return 0

    if args.cmd == "receipt":
        with open(args.envelope, "r", encoding="utf-8") as f:
            env = json.load(f)
        with open(args.secret_key, "r", encoding="utf-8") as f:
            sk = f.read().strip()
        try:
            receipt = make_receipt(env, sk)
        except (ReceiptError, ValueError) as e:
            print("REFUSED: %s" % e, file=sys.stderr)
            return 2
        if args.log:
            receipt_log_append(env, sk, args.log)
        print(json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2))
        return 0

    if args.cmd == "verify-receipt":
        with open(args.receipt, "r", encoding="utf-8") as f:
            receipt = json.load(f)
        result = verify_receipt(receipt)
        print(result)
        return 0 if result == "PASS" else 1

    if args.cmd == "verify-receipt-log":
        rep = verify_receipt_log(args.log)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep["verdict"] == "PASS" else 1

    if args.cmd == "selftest":
        return 0 if selftest() == 0 else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
