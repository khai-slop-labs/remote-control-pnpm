"""The public key a dispatch names, and the keys this refuses to encrypt to.

A recipient key is published: it travels as a dispatch input, into a public run's
log, and nothing is lost by that, because a public key is what encrypts and only
the private key it was generated with decrypts. That is the whole reason the key
comes in as an input rather than living in a secret.

So "too weak" does not mean here what it means of a passphrase. This key is not
a passphrase and cannot be guessed at. What the checks catch is a key that was
**not generated**: truncated in transit, typed, pasted from the wrong place, or
left as a placeholder. A result sealed to such a key is either unreadable by the
agent that asked for it or readable by everyone, and both defeat the dispatch.

Four checks, in the order `parse` runs them:

1. **The prefix and the encoding.** Base64url after `keyprefix.PUBLIC`.
2. **The length.** A key is `LENGTH` bytes, so a truncated paste stops here.
3. **Each half, by the library.** ML-KEM-768 requires every one of its 768
   coefficients to fall below the modulus, which is a strong test on its own:
   of 2000 halves of random bytes the library accepted none, and it rejects a
   half derived by hashing a passphrase. X25519 is checked by attempting an
   exchange, which the library refuses against a point of small order, so no
   table of such points is recorded here.
4. **A floor on distinct byte values.** The halves the modulus check does admit
   without being generated are the low-valued ones: all zero, all `0x01`, the
   two alternating. Each holds at most two distinct bytes where a generated key
   holds 246 to 256, measured over 300 of them.

The fourth is the only heuristic, and it guards the post-quantum half rather
than the key as a whole: an all-zero ML-KEM half beside a generated X25519 half
passes every sound check, and encapsulating to it leaves that half of the hybrid
offering nothing, which is the one thing the hybrid was chosen for.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import keyprefix
from .errors import Refused

MLKEM_LENGTH = 1184
X25519_LENGTH = 32
LENGTH = MLKEM_LENGTH + X25519_LENGTH

MINIMUM_DISTINCT_BYTES = 192


def parse(text: str) -> hpke.MLKEM768X25519PublicKey:
    """`text` as a recipient key, or a refusal saying what is wrong with it.

    The checks run in order of what they prove, so a key that is wrong in more
    than one way is reported by the soundest check that rejects it. An all-zero
    key is a small-order X25519 half, and saying so is more use than saying it
    holds few distinct bytes.
    """
    raw = _decode(text)
    if len(raw) != LENGTH:
        raise Refused(f"a recipient key is {LENGTH} bytes and this one is {len(raw)}")
    mlkem_half = _mlkem_half(raw[:MLKEM_LENGTH])
    x25519_half = _x25519_half(raw[MLKEM_LENGTH:])
    _require_generated(raw)
    return hpke.MLKEM768X25519PublicKey(mlkem_half, x25519_half)


def encode(mlkem_public: mlkem.MLKEM768PublicKey, x25519_public: X25519PublicKey) -> str:
    """The two halves as the one string a dispatch carries."""
    raw = mlkem_public.public_bytes_raw() + x25519_public.public_bytes_raw()
    return keyprefix.PUBLIC + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode(text: str) -> bytes:
    body = text.strip().removeprefix(keyprefix.PUBLIC)
    if body == text.strip():
        raise Refused(f"a recipient key starts {keyprefix.PUBLIC}; run tools/keygen.py to make one")
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (ValueError, TypeError) as failure:
        raise Refused("the recipient key is not base64url after its prefix") from failure


def _mlkem_half(raw: bytes) -> mlkem.MLKEM768PublicKey:
    """The ML-KEM half, which the library checks against the modulus.

    Its message for a half of the right length whose coefficients are out of
    range says the length, which is the one thing that is not wrong with it, so
    the refusal is worded here instead.
    """
    try:
        return mlkem.MLKEM768PublicKey.from_public_bytes(raw)
    except ValueError as failure:
        raise Refused(
            "the recipient key's ML-KEM half is not a public key this library accepts. "
            "Its coefficients have to fall below the modulus, which a generated key's do "
            "and bytes from anywhere else do not"
        ) from failure


def _x25519_half(raw: bytes) -> X25519PublicKey:
    """The X25519 half, checked by attempting an exchange against it."""
    half = X25519PublicKey.from_public_bytes(raw)
    try:
        X25519PrivateKey.generate().exchange(half)
    except ValueError as failure:
        raise Refused(
            "the recipient key's X25519 half is a point of small order, which would "
            "leave that half of the hybrid contributing nothing"
        ) from failure
    return half


def _require_generated(raw: bytes) -> None:
    """Refuse a key whose bytes say it was not generated."""
    distinct = len(set(raw))
    if distinct < MINIMUM_DISTINCT_BYTES:
        raise Refused(
            f"the recipient key holds {distinct} distinct byte values and a generated one holds "
            f"at least {MINIMUM_DISTINCT_BYTES}. Run tools/keygen.py rather than composing a key"
        )
