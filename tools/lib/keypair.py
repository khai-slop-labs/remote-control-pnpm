"""Generating a recipient key, and the wire form of the half that stays home.

The two halves travel differently and the module keeps that visible:

- The public half goes out, as `recipient.encode` writes it. A dispatch carries
  it, a public run logs it, and that costs nothing.
- The private half never leaves the machine that generated it. Its wire form
  exists so one process can write it and another can read it back, not so it can
  be sent anywhere.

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


def parse_private(text: str) -> hpke.MLKEM768X25519PrivateKey:
    """A stored private key as the one HPKE decrypts with."""
    raw = _decode_private(text.strip())
    if len(raw) != PRIVATE_LENGTH:
        raise Refused(f"a private key is {PRIVATE_LENGTH} bytes and this one is {len(raw)}")
    try:
        mlkem_private = mlkem.MLKEM768PrivateKey.from_seed_bytes(raw[:MLKEM_SEED_LENGTH])
        x25519_private = X25519PrivateKey.from_private_bytes(raw[MLKEM_SEED_LENGTH:])
    except ValueError as failure:
        raise Refused("the private key's bytes are not a valid key pair") from failure
    return hpke.MLKEM768X25519PrivateKey(mlkem_private, x25519_private)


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
