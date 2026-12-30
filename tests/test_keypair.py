"""The generated pair, what `parse_private` refuses, and the half it derives.

One generator serves two kinds of key. A recipient key's private half stays on
the machine that made it; a control key's is given to the control, because the
control is what has to read a sealed request. The derivation is here because the
control must be able to publish its public half without a copy of it existing
anywhere to go stale.
"""

from __future__ import annotations

import base64
import unittest

from lib import keypair, keyprefix, recipient, sealed
from lib.errors import Refused

GHSA = "GHSA-abcd-abcd-abcd"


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


class ThePublicHalfDerivedFromAPrivateKey(unittest.TestCase):
    """A control key's public half is derived rather than stored beside it.

    A stored copy survives a rotation the secret does not: the dispatcher goes on
    sealing to a key the control no longer holds, and nothing says so until a
    request fails to open. Derived, there is nowhere for a stale copy to live.
    """

    def test_it_is_the_half_the_pair_was_generated_with(self) -> None:
        pair = keypair.generate()
        self.assertEqual(keypair.public_of(pair.private_key), pair.public_key)

    def test_it_is_a_key_a_dispatch_can_carry(self) -> None:
        pair = keypair.generate()
        self.assertIsNotNone(recipient.parse(keypair.public_of(pair.private_key)))

    def test_a_request_sealed_to_it_opens_with_the_private_key_it_came_from(self) -> None:
        pair = keypair.generate()
        written = sealed.seal_request(
            b"a confidential reply", recipient.parse(keypair.public_of(pair.private_key)), "comment-create", GHSA
        )
        opened = sealed.open_request(written, keypair.parse_private(pair.private_key), "comment-create", GHSA)
        self.assertEqual(opened, b"a confidential reply")

    def test_a_malformed_key_is_refused_the_same_way_by_both_readers(self) -> None:
        """One parse serves both, so neither can drift into accepting what the other refuses."""
        for text in ("", "rcpk1AAAA", keyprefix.PRIVATE + "AAAA", "nonsense"):
            with self.subTest(key=text[:12]):
                with self.assertRaises(Refused):
                    keypair.parse_private(text)
                with self.assertRaises(Refused):
                    keypair.public_of(text)

    def test_no_refusal_quotes_the_key_it_would_not_read(self) -> None:
        """A key that is malformed is still a secret, and part of it may be right."""
        body = "A1b2C3d4E5f6G7h8I9j0" * 3
        with self.assertRaises(Refused) as caught:
            keypair.public_of(keyprefix.PRIVATE + body)
        self.assertNotIn(body, str(caught.exception))


class TheHalvesAStoredKeyHolds(unittest.TestCase):
    def test_they_rebuild_the_key_that_was_generated(self) -> None:
        pair = keypair.generate()
        halves = keypair.halves(pair.private_key)
        rebuilt = recipient.encode(halves.mlkem.public_key(), halves.x25519.public_key())
        self.assertEqual(rebuilt, pair.public_key)
