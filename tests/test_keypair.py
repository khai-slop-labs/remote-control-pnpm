"""The generated pair, and what `parse_private` refuses."""

from __future__ import annotations

import base64
import unittest

from lib import keypair, keyprefix
from lib.errors import Refused


class AGeneratedPair(unittest.TestCase):
    def test_carries_each_half_in_its_own_form(self) -> None:
        pair = keypair.generate()
        self.assertTrue(pair.public_key.startswith(keyprefix.PUBLIC))
        self.assertTrue(pair.private_key.startswith(keyprefix.PRIVATE))

    def test_holds_neither_half_inside_the_other(self) -> None:
        """So printing the public key cannot print the private one by accident."""
        pair = keypair.generate()
        self.assertNotIn(pair.private_key.removeprefix(keyprefix.PRIVATE), pair.public_key)
        self.assertNotIn(pair.public_key.removeprefix(keyprefix.PUBLIC), pair.private_key)

    def test_differs_between_calls(self) -> None:
        self.assertNotEqual(keypair.generate().public_key, keypair.generate().public_key)

    def test_parses_back_as_a_private_key(self) -> None:
        self.assertIsNotNone(keypair.parse_private(keypair.generate().private_key))

    def test_parses_back_with_the_newline_a_file_ends_with(self) -> None:
        self.assertIsNotNone(keypair.parse_private(keypair.generate().private_key + "\n"))


class AMalformedPrivateKey(unittest.TestCase):
    def test_without_the_prefix_is_refused(self) -> None:
        body = keypair.generate().private_key.removeprefix(keyprefix.PRIVATE)
        with self.assertRaisesRegex(Refused, keyprefix.PRIVATE):
            keypair.parse_private(body)

    def test_that_is_not_base64url_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, "base64url"):
            keypair.parse_private(keyprefix.PRIVATE + "not base64!!")

    def test_of_the_wrong_length_is_refused(self) -> None:
        short = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
        with self.assertRaisesRegex(Refused, "is 32"):
            keypair.parse_private(keyprefix.PRIVATE + short)

    def test_that_is_really_a_public_key_is_refused(self) -> None:
        with self.assertRaisesRegex(Refused, keyprefix.PRIVATE):
            keypair.parse_private(keypair.generate().public_key)
