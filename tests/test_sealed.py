"""That a ciphertext opens for the one key and the one advisory, and no other."""

from __future__ import annotations

import base64
import os
import unittest

from lib import keypair, recipient, sealed
from lib.errors import Refused

GHSA = "GHSA-abcd-abcd-abcd"
ANOTHER_GHSA = "GHSA-wxyz-wxyz-wxyz"
PLAINTEXT = b'{"summary": "a defect under embargo"}'
LEAKED = "a defect under embargo"


class ASealedMessage(unittest.TestCase):
    def test_opens_with_its_own_key(self) -> None:
        pair = keypair.generate()
        ciphertext = sealed.seal(PLAINTEXT, recipient.parse(pair.public_key), GHSA)
        opened = sealed.unseal(ciphertext, keypair.parse_private(pair.private_key), GHSA)
        self.assertEqual(opened, PLAINTEXT)

    def test_holds_none_of_the_plaintext(self) -> None:
        pair = keypair.generate()
        ciphertext = sealed.seal(PLAINTEXT, recipient.parse(pair.public_key), GHSA)
        self.assertNotIn(LEAKED, ciphertext)
        self.assertNotIn("summary", ciphertext)

    def test_differs_each_time_the_same_plaintext_is_sealed(self) -> None:
        """HPKE encapsulates a fresh key per message, so a repeat is unrecognisable."""
        key = recipient.parse(keypair.generate().public_key)
        self.assertNotEqual(sealed.seal(PLAINTEXT, key, GHSA), sealed.seal(PLAINTEXT, key, GHSA))


class ItsSize(unittest.TestCase):
    """That a big result is no harder to seal than a small one.

    The recipient's key encrypts a fresh symmetric key and that key encrypts the
    text, so the cost of the public-key operation is paid once on a fixed-size
    secret. What a reader can check from outside is that the overhead does not
    move: were the key used on the text itself, it would grow with the message.
    """

    def test_the_overhead_is_the_same_at_every_message_size(self) -> None:
        key = recipient.parse(keypair.generate().public_key)
        for size in (1, 33, 1024, 64 * 1024):
            with self.subTest(size=size):
                ciphertext = sealed.seal(os.urandom(size), key, GHSA)
                padded = ciphertext + "=" * (-len(ciphertext) % 4)
                raw = base64.urlsafe_b64decode(padded)
                self.assertEqual(len(raw) - size, sealed.OVERHEAD)

    def test_a_result_far_larger_than_any_advisory_still_opens(self) -> None:
        pair = keypair.generate()
        message = os.urandom(1024 * 1024)
        ciphertext = sealed.seal(message, recipient.parse(pair.public_key), GHSA)
        opened = sealed.unseal(ciphertext, keypair.parse_private(pair.private_key), GHSA)
        self.assertEqual(opened, message)


class AMessageThatDoesNotOpen(unittest.TestCase):
    def sealed_to_a_new_key(self) -> tuple[str, str]:
        pair = keypair.generate()
        return sealed.seal(PLAINTEXT, recipient.parse(pair.public_key), GHSA), pair.private_key

    def test_under_another_key(self) -> None:
        ciphertext, _ = self.sealed_to_a_new_key()
        other = keypair.parse_private(keypair.generate().private_key)
        with self.assertRaisesRegex(Refused, "would not open"):
            sealed.unseal(ciphertext, other, GHSA)

    def test_under_another_advisory(self) -> None:
        """The advisory is bound into the key schedule, so a ciphertext cannot move.

        Without this a result for a closed advisory could be pasted under an
        embargoed one's identifier and read as that advisory's text.
        """
        ciphertext, private_key = self.sealed_to_a_new_key()
        with self.assertRaisesRegex(Refused, "would not open"):
            sealed.unseal(ciphertext, keypair.parse_private(private_key), ANOTHER_GHSA)

    def test_after_one_character_is_altered(self) -> None:
        ciphertext, private_key = self.sealed_to_a_new_key()
        replacement = "A" if ciphertext[-2] != "A" else "B"
        altered = ciphertext[:-2] + replacement + ciphertext[-1]
        with self.assertRaisesRegex(Refused, "would not open"):
            sealed.unseal(altered, keypair.parse_private(private_key), GHSA)

    def test_that_is_not_base64url(self) -> None:
        private_key = keypair.parse_private(keypair.generate().private_key)
        with self.assertRaisesRegex(Refused, "base64url"):
            sealed.unseal("not base64!!", private_key, GHSA)


class TheInfoString(unittest.TestCase):
    def test_names_the_advisory(self) -> None:
        self.assertIn(GHSA.encode(), sealed.info(GHSA))

    def test_differs_between_advisories(self) -> None:
        self.assertNotEqual(sealed.info(GHSA), sealed.info(ANOTHER_GHSA))
