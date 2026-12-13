"""Pure-Python Ed25519 (RFC 8032), no external dependencies.

Port of the RFC 8032 / original Ed25519 reference algorithm. This is NOT
constant-time and is intended for reference implementations, receipts and
low-volume signing -- not for high-throughput or adversarial side-channel
environments. For production signing at scale, swap in an audited
implementation (e.g. the `cryptography` package); the receipt format in
`receipts.py` is signature-algorithm agnostic.
"""

from __future__ import annotations

import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int, sign: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != sign:
        x = _P - x
    return x


_By = 4 * _inv(5) % _P
_Bx = _xrecover(_By, 0)
_B = [_Bx % _P, _By % _P]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    dd = _D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + dd)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - dd)
    return [x3 % _P, y3 % _P]


def _is_on_curve(P) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _P == 0


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    raw = bytearray(32)
    for i, b in enumerate(bits):
        if b:
            raw[i // 8] |= 1 << (i % 8)
    return bytes(raw)


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("point encoding must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x_sign = s[31] >> 7
    x = _xrecover(y, x_sign)
    if x & 1 != x_sign:
        x = _P - x
    P = [x, y]
    if not _is_on_curve(P):
        raise ValueError("decoding point that is not on curve")
    return P


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _secret_expand(secret: bytes):
    if len(secret) != 32:
        raise ValueError("secret key must be 32 bytes")
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def generate_secret() -> bytes:
    """Return 32 random bytes usable as an Ed25519 secret key."""
    import os

    return os.urandom(32)


def public_from_secret(secret: bytes) -> bytes:
    a, _prefix = _secret_expand(secret)
    return _encode_point(_scalarmult(_B, a))


def sign(secret: bytes, msg: bytes) -> bytes:
    a, prefix = _secret_expand(secret)
    A = _encode_point(_scalarmult(_B, a))
    r = _hint(prefix + msg) % _L
    R = _encode_point(_scalarmult(_B, r))
    h = _hint(R + A + msg) % _L
    s = (r + h * a) % _L
    return R + s.to_bytes(32, "little")


def verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if len(public) != 32:
        raise ValueError("public key must be 32 bytes")
    if len(signature) != 64:
        raise ValueError("signature must be 64 bytes")
    A = _decode_point(public)
    R = _decode_point(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = _hint(signature[:32] + public + msg) % _L
    sB = _scalarmult(_B, s)
    hA = _scalarmult(A, h)
    RhA = _edwards(R, hA)
    return sB == RhA
