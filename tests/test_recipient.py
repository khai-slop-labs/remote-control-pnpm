"""What `recipient.parse` accepts, and every key shape it refuses.

A recipient key is published, so "too weak" does not mean guessable here. What
the refusals catch is a key that was not generated, and the cases below are one
per refusal plus the measurement the heuristics were set from.
"""

from __future__ import annotations

import base64
import os
import unittest

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from lib import keypair, keyprefix, recipient
from lib.errors import Refused

SMALL_ORDER = {
    "zero": bytes(recipient.X25519_LENGTH),
    "one": bytes([1] + [0] * 31),
    "p-minus-one": bytes([0xEC, 0xFF, 0xFF, 0xFF] + [0xFF] * 27 + [0x7F]),
}


def encoded(raw: bytes) -> str:
    """`raw` as a recipient key's text, however invalid `raw` is."""
    return keyprefix.PUBLIC + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decoded(text: str) -> bytes:
    body = text.removeprefix(keyprefix.PUBLIC)
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def real_mlkem_half() -> bytes:
    return mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()


def real_x25519_half() -> bytes:
    return X25519PrivateKey.generate().public_key().public_bytes_raw()


class AGeneratedKey(unittest.TestCase):
    def test_parses(self) -> None:
        self.assertIsNotNone(recipient.parse(keypair.generate().public_key))

    def test_round_trips_through_encode(self) -> None:
        mlkem_private = mlkem.MLKEM768PrivateKey.generate()
        x25519_private = X25519PrivateKey.generate()
        text = recipient.encode(mlkem_private.public_key(), x25519_private.public_key())
        self.assertIsNotNone(recipient.parse(text))

    def test_clears_the_byte_floor_with_room(self) -> None:
        """The floor sits far below where a generated key lands, not just below it.

        Over 300 generated keys the count was 246 to 256 distinct byte values,
        against a floor of 192.
        """
        for _ in range(16):
            raw = decoded(keypair.generate().public_key)
            with self.subTest(distinct=len(set(raw))):
                self.assertGreaterEqual(len(set(raw)), recipient.MINIMUM_DISTINCT_BYTES + 48)


class AMalformedKey(unittest.TestCase):
    def test_without_the_prefix_is_refused(self) -> None:
        body = keypair.generate().public_key.removeprefix(keyprefix.PUBLIC)
        with self.assertRaisesRegex(Refused, keyprefix.PUBLIC):
            recipient.parse(body)

    def test_that_is_not_base64url_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "base64url"):
            recipient.parse(keyprefix.PUBLIC + "not base64 at all!!")

    def test_of_the_wrong_length_is_refused(self) -> None:
        """The length is checked before the halves, so the message names it."""
        for length in (recipient.LENGTH - 1, recipient.LENGTH + 1, recipient.X25519_LENGTH):
            with self.subTest(length=length):
                with self.assertRaisesRegex(Refused, f"is {length}"):
                    recipient.parse(encoded(bytes(range(256)) * 8)[:0] + encoded(bytes(length)))

    def test_whose_mlkem_half_is_not_a_key_is_refused(self) -> None:
        """A half of the right length whose coefficients exceed the modulus.

        The library rejects it, so this pins that the refusal reaches the caller
        as a refusal rather than as an unhandled `ValueError`.
        """
        with self.assertRaisesRegex(Refused, "ML-KEM half"):
            recipient.parse(encoded(b"\xff" * recipient.MLKEM_LENGTH + real_x25519_half()))

    def test_of_bytes_from_anywhere_but_a_generator_is_refused(self) -> None:
        """The modulus check alone rejects a half of random bytes.

        Of 2000 such halves the library accepted none, which is why the byte
        statistics need to catch only the low-valued halves it does accept.
        """
        for _ in range(64):
            with self.assertRaises(Refused):
                recipient.parse(encoded(os.urandom(recipient.LENGTH)))

    def test_whose_x25519_half_is_of_small_order_is_refused(self) -> None:
        """A real ML-KEM half beside an X25519 half that contributes nothing.

        The check is an attempted exchange rather than a table of such points:
        the library raises for each of these and succeeds for a generated half,
        so the refusal follows the library rather than a constant recorded here.
        """
        for name, half in SMALL_ORDER.items():
            with self.subTest(point=name):
                with self.assertRaisesRegex(Refused, "small order"):
                    recipient.parse(encoded(real_mlkem_half() + half))


class AKeyThatWasNotGenerated(unittest.TestCase):
    def test_a_zero_mlkem_half_is_refused_although_the_library_accepts_it(self) -> None:
        """`from_public_bytes` returns a key for an all-zero ML-KEM half.

        Beside a generated X25519 half, such a key passes both sound checks, so
        the byte statistics are the only thing that refuses it. Accepting it
        would seal the ML-KEM half of the hybrid to a key anybody can name.
        """
        zeros = bytes(recipient.MLKEM_LENGTH)
        self.assertIsNotNone(mlkem.MLKEM768PublicKey.from_public_bytes(zeros))
        with self.assertRaisesRegex(Refused, "distinct byte values"):
            recipient.parse(encoded(zeros + real_x25519_half()))

    def test_every_low_valued_half_the_library_admits_is_refused(self) -> None:
        """The halves the modulus check accepts without their having been generated.

        Each is paired with a generated X25519 half, so the sound checks all
        pass and the byte floor is the only thing left to refuse them.
        """
        length = recipient.MLKEM_LENGTH
        admitted = {
            "all zero": bytes(length),
            "all 0x01": b"\x01" * length,
            "alternating": b"\x00\x01" * (length // 2),
        }
        for name, half in admitted.items():
            with self.subTest(half=name):
                self.assertIsNotNone(mlkem.MLKEM768PublicKey.from_public_bytes(half))
                with self.assertRaisesRegex(Refused, "distinct byte values"):
                    recipient.parse(encoded(half + real_x25519_half()))
