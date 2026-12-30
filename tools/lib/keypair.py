"""Generating a key pair, and reading the half that decrypts back off disk.

One generator serves two kinds of key, which travel in opposite directions and
keep opposite rules about where the private half may live. The module cannot
promise one property for both, so it names them apart:

- A **recipient key** seals a result coming back. Its private half never leaves
  the machine that generated it: no dispatch input carries it, no workflow reads
  it, and this repository refuses to commit it.
- A **control key** seals a request going in. Its private half is given to the
  control, as a repository secret, because the control is what has to read it.
  It therefore lives somewhere a recipient key never may, and whoever holds that
  secret store can read every request ever sealed to it.

What is true of both halves of both kinds:

- The public half goes out, as `recipient.encode` writes it. A dispatch carries
  it, a public run logs it, and that costs nothing, because it only encrypts.
- The private half is never printed, never logged, and never an input. A
  capability that holds one derives the public half with `public_of` rather than
  being told it, so no copy of it can go stale.

The private form stores seeds rather than expanded keys: ML-KEM-768's 64-byte
seed and X25519's 32-byte scalar, which is every byte needed to rebuild the
private key and 96 bytes in all.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import keyprefix, recipient
from .errors import Refused

MLKEM_SEED_LENGTH = 64
X25519_SCALAR_LENGTH = 32
PRIVATE_LENGTH = MLKEM_SEED_LENGTH + X25519_SCALAR_LENGTH


@dataclass(frozen=True)
class KeyPair:
    """A generated recipient key, in the two forms the two halves are used in."""

    public_key: str
    """What a dispatch carries, as `recipient.parse` reads it back."""

    private_key: str
    """What `tools/decrypt.py` reads, and what nothing else may ever see."""


def generate() -> KeyPair:
    """A new key pair, from the operating system's random source."""
    mlkem_private = mlkem.MLKEM768PrivateKey.generate()
    x25519_private = X25519PrivateKey.generate()
    return KeyPair(
        public_key=recipient.encode(mlkem_private.public_key(), x25519_private.public_key()),
        private_key=_encode_private(mlkem_private, x25519_private),
    )


@dataclass(frozen=True)
class Halves:
    """A private key's two component keys, which both of its forms are built from.

    HPKE's own private key is opaque: it offers a public key that cannot be
    encoded, so the halves are kept here instead. Deriving the public key and
    decrypting with the private one are then the same parse, which is the point
    — two parses would be two places for the validation to drift apart.
    """

    mlkem: mlkem.MLKEM768PrivateKey
    x25519: X25519PrivateKey


def halves(text: str) -> Halves:
    """A stored private key's two component keys, or a refusal naming what is wrong.

    No refusal quotes the key. A private key that is malformed is still a secret,
    and a message naming its bytes would publish the part that was right.
    """
    raw = _decode_private(text.strip())
    if len(raw) != PRIVATE_LENGTH:
        raise Refused(f"a private key is {PRIVATE_LENGTH} bytes and this one is {len(raw)}")
    try:
        return Halves(
            mlkem=mlkem.MLKEM768PrivateKey.from_seed_bytes(raw[:MLKEM_SEED_LENGTH]),
            x25519=X25519PrivateKey.from_private_bytes(raw[MLKEM_SEED_LENGTH:]),
        )
    except ValueError as failure:
        raise Refused("the private key's bytes are not a valid key pair") from failure


def parse_private(text: str) -> hpke.MLKEM768X25519PrivateKey:
    """A stored private key as the one HPKE decrypts with."""
    pair = halves(text)
    return hpke.MLKEM768X25519PrivateKey(pair.mlkem, pair.x25519)


def public_of(text: str) -> str:
    """The public half of a stored private key, as a dispatch would carry it.

    A control key's public half has to reach whoever seals a request to it, and
    a copy of it committed beside the secret would survive a rotation the secret
    did not: the sealer would keep sealing to a key the control no longer holds,
    and nothing would say so until a request failed to open. Derived here, there
    is nowhere for a stale copy to live.
    """
    pair = halves(text)
    return recipient.encode(pair.mlkem.public_key(), pair.x25519.public_key())


def _encode_private(mlkem_private: mlkem.MLKEM768PrivateKey, x25519_private: X25519PrivateKey) -> str:
    raw = mlkem_private.private_bytes_raw() + x25519_private.private_bytes_raw()
    return keyprefix.PRIVATE + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_private(text: str) -> bytes:
    body = text.removeprefix(keyprefix.PRIVATE)
    if body == text:
        raise Refused(f"a private key starts {keyprefix.PRIVATE}; run tools/keygen.py to make one")
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (ValueError, TypeError) as failure:
        raise Refused("the private key is not base64url after its prefix") from failure
