"""That a ciphertext opens for the one key and the one act, and no other.

Two directions are sealed here and they must not be interchangeable. A result
goes to the agent that asked for it; a request goes to the control that performs
it. Each is bound under a label of its own, so neither opens as the other even
when one key holds both ends.
"""

from __future__ import annotations

import base64
import os
import unittest

from cryptography.hazmat.primitives import hpke
from lib import keypair, recipient, sealed
from lib.errors import Refused
from lib.sealed import SEALS_INPUT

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


CAPABILITY = "comment-create"
ANOTHER_CAPABILITY = "draft-update"
REQUEST = b"the exact detail of a defect still under embargo"


def control_pair() -> tuple[hpke.MLKEM768X25519PublicKey, hpke.MLKEM768X25519PrivateKey]:
    """A control key, as both halves are used: public to seal, private to open."""
    pair = keypair.generate()
    return recipient.parse(keypair.public_of(pair.private_key)), keypair.parse_private(pair.private_key)


class ASealedRequest(unittest.TestCase):
    def test_opens_for_the_capability_and_advisory_it_was_sealed_for(self) -> None:
        public, private = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        self.assertEqual(sealed.open_request(written, private, CAPABILITY, GHSA), REQUEST)

    def test_is_marked_so_a_plaintext_input_is_not_mistaken_for_one(self) -> None:
        public, _ = control_pair()
        self.assertTrue(sealed.is_sealed(sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)))
        self.assertFalse(sealed.is_sealed("an ordinary comment body"))
        self.assertFalse(sealed.is_sealed(""))

    def test_holds_none_of_the_plaintext(self) -> None:
        public, _ = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        self.assertNotIn("embargo", written)
        self.assertNotIn("defect", written)

    def test_an_advisory_that_does_not_exist_yet_seals_under_a_placeholder(self) -> None:
        """`draft-create` files the advisory, so there is no identifier to bind to."""
        public, private = control_pair()
        written = sealed.seal_request(REQUEST, public, "draft-create", None)
        self.assertEqual(sealed.open_request(written, private, "draft-create", None), REQUEST)
        self.assertIn(sealed.NO_ADVISORY, sealed.request_info("draft-create", None).decode())


class ARequestThatDoesNotOpen(unittest.TestCase):
    """What a ciphertext may not be moved between, and the refusal it earns."""

    def test_another_capability_refuses_it(self) -> None:
        public, private = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        with self.assertRaises(Refused):
            sealed.open_request(written, private, ANOTHER_CAPABILITY, GHSA)

    def test_another_advisory_refuses_it(self) -> None:
        public, private = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        with self.assertRaises(Refused):
            sealed.open_request(written, private, CAPABILITY, ANOTHER_GHSA)

    def test_another_key_refuses_it(self) -> None:
        public, _ = control_pair()
        _, other = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        with self.assertRaises(Refused):
            sealed.open_request(written, other, CAPABILITY, GHSA)

    def test_text_that_is_not_base64url_refuses_it(self) -> None:
        _, private = control_pair()
        with self.assertRaises(Refused):
            sealed.open_request("rcsreq1 not base64", private, CAPABILITY, GHSA)

    def test_no_refusal_quotes_anything_it_recovered(self) -> None:
        """The log this runs in is public, which is the whole reason for sealing."""
        public, _ = control_pair()
        _, other = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        with self.assertRaises(Refused) as caught:
            sealed.open_request(written, other, CAPABILITY, GHSA)
        self.assertNotIn("embargo", str(caught.exception))
        self.assertNotIn(written, str(caught.exception))


class TheTwoDirections(unittest.TestCase):
    """Neither kind of ciphertext opens as the other, under one key."""

    def test_a_result_does_not_open_as_a_request(self) -> None:
        public, private = control_pair()
        result = sealed.seal(PLAINTEXT, public, GHSA)
        with self.assertRaises(Refused):
            sealed.open_request(result, private, CAPABILITY, GHSA)

    def test_a_request_does_not_open_as_a_result(self) -> None:
        public, private = control_pair()
        written = sealed.seal_request(REQUEST, public, CAPABILITY, GHSA)
        with self.assertRaises(Refused):
            sealed.unseal(written.removeprefix("rcsreq1"), private, GHSA)

    def test_the_two_labels_are_not_the_same(self) -> None:
        self.assertNotEqual(sealed.LABEL, sealed.REQUEST_LABEL)

    def test_the_result_label_is_unchanged_so_a_stored_result_still_opens(self) -> None:
        """`tools/decrypt.py` opens results sealed by runs that are already over."""
        self.assertEqual(sealed.info(GHSA), f"remote-control-pnpm/advisory/v1 {GHSA}".encode())


class WhichCapabilitiesTakeASealedInput(unittest.TestCase):
    def test_they_are_the_ones_whose_input_can_be_the_advisory_s_own_text(self) -> None:
        self.assertEqual(SEALS_INPUT, {"comment-create", "draft-create", "draft-update"})

    def test_a_capability_addressed_only_by_an_identifier_is_not_one(self) -> None:
        for command in ("list", "get", "publish", "close", "request-cve", "fork-create"):
            with self.subTest(capability=command):
                self.assertNotIn(command, SEALS_INPUT)
