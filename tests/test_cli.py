"""The entry point the workflows call, and what it reads from the environment."""

from __future__ import annotations

import unittest
from unittest import mock

import advisory
from lib import keypair, reach, recipient, sealed
from lib.errors import Fault, Refused
from lib.target import DEFAULT

ENVIRONMENT = {
    advisory.TOKEN: "a-token",
    advisory.CONTROL_PRIVATE: "false",
}


class Commands(unittest.TestCase):
    def test_the_capabilities_are_the_ones_the_readme_documents(self) -> None:
        self.assertEqual(
            set(advisory.COMMANDS),
            {
                "list",
                "get",
                "draft-create",
                "draft-update",
                "publish",
                "close",
                "request-cve",
                "fork-create",
                "comment-create",
            },
        )

    def test_no_argument_is_a_fault_rather_than_a_default_capability(self) -> None:
        self.assertEqual(advisory.main([]), advisory.FAULT)

    def test_an_unknown_capability_is_a_fault(self) -> None:
        self.assertEqual(advisory.main(["withdraw"]), advisory.FAULT)

    def test_two_arguments_are_a_fault_because_one_capability_runs_at_a_time(self) -> None:
        self.assertEqual(advisory.main(["list", "get"]), advisory.FAULT)


class Settings(unittest.TestCase):
    def test_no_repository_named_is_the_pinned_default(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertEqual(advisory.capabilities().repository, DEFAULT)

    def test_the_flag_decides_what_may_be_said_about_an_embargoed_advisory(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_PRIVATE: "true"}, clear=True):
            self.assertIs(advisory.capabilities().control_is_private, True)

    def test_a_missing_token_is_the_workflow_s_fault(self) -> None:
        with mock.patch.dict("os.environ", {advisory.CONTROL_PRIVATE: "false"}, clear=True):
            with self.assertRaises(Fault):
                advisory.capabilities()

    def test_a_repository_this_remote_control_does_not_serve_is_refused(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.REPOSITORY: "attacker/repo"}, clear=True):
            with self.assertRaises(Refused):
                advisory.capabilities()


class Recipient(unittest.TestCase):
    def test_no_key_named_is_no_recipient_rather_than_a_refusal(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertIsNone(advisory.capabilities().recipient)

    def test_a_generated_key_is_read(self) -> None:
        named = {**ENVIRONMENT, advisory.RECIPIENT: keypair.generate().public_key}
        with mock.patch.dict("os.environ", named, clear=True):
            self.assertIsNotNone(advisory.capabilities().recipient)

    def test_a_key_that_was_not_generated_is_refused_before_any_request(self) -> None:
        """So a weak key stops the run rather than sealing a result to it."""
        named = {**ENVIRONMENT, advisory.RECIPIENT: "rcpk1" + "A" * 1622}
        with mock.patch.dict("os.environ", named, clear=True):
            with self.assertRaises(Refused):
                advisory.capabilities()


class Proof(unittest.TestCase):
    """The exit status a listing gets when it proved nothing about the token.

    The result is still written, so a caller reads the listing and the reason
    together. Only the status changes, and it changes so that an agent cannot
    read an unproven empty queue as an empty queue.
    """

    def test_a_listing_that_proved_the_token_can_see_a_report_exits_zero(self) -> None:
        proven = {reach.REPORT_KEY: {"demanded": True, "proven": True}}
        self.assertEqual(advisory._proof(proven), 0)

    def test_a_listing_that_proved_nothing_exits_two(self) -> None:
        unproven = {reach.REPORT_KEY: reach.assess("any", []).report()}
        self.assertEqual(advisory._proof(unproven), advisory.UNPROVEN)

    def test_two_is_neither_a_refusal_nor_a_fault(self) -> None:
        """A third outcome, because it is neither a bad request nor a broken run."""
        self.assertNotIn(advisory.UNPROVEN, {advisory.REFUSED, advisory.FAULT, 0})

    def test_a_capability_that_reports_no_listing_exits_zero(self) -> None:
        self.assertEqual(advisory._proof({"ghsa_id": "GHSA-abcd-abcd-abcd"}), 0)

    def test_a_request_for_published_advisories_exits_zero(self) -> None:
        asked = {reach.REPORT_KEY: reach.assess("published", []).report()}
        self.assertEqual(advisory._proof(asked), 0)


class Fields(unittest.TestCase):
    """Parsing a write's payload, which is text by the time it reaches here.

    It takes the text rather than reading the environment, because a sealed
    payload is opened first and the parse must read what came out rather than
    what came in.
    """

    def test_a_json_object_is_read(self) -> None:
        self.assertEqual(advisory._fields('{"summary": "a summary"}'), {"summary": "a summary"})

    def test_text_that_is_not_json_is_refused(self) -> None:
        with self.assertRaises(Refused):
            advisory._fields("summary=a summary")

    def test_json_that_is_not_an_object_is_refused(self) -> None:
        for text in ("[]", '"a summary"', "3", "null"):
            with self.subTest(text=text):
                with self.assertRaises(Refused):
                    advisory._fields(text)

    def test_a_refusal_does_not_quote_the_payload_it_could_not_parse(self) -> None:
        """A sealed payload is opened before this, so the text here may be embargoed."""
        marker = "EMBARGOED-MARKER-DO-NOT-PUBLISH"
        with self.assertRaises(Refused) as caught:
            advisory._fields(f'{{"summary": "{marker}", "unterminated')
        self.assertNotIn(marker, str(caught.exception))


class CommentBody(unittest.TestCase):
    """An empty body is refused, which is a thing the dispatcher can act on.

    The entry point reads the body as optional so that an empty one reaches the
    capability and is refused there. Read as required it would be a fault, and a
    fault tells the caller not to retry the one input they can correct.
    """

    def test_an_empty_body_is_a_refusal_rather_than_a_fault(self) -> None:
        named = {**ENVIRONMENT, advisory.GHSA: "GHSA-abcd-abcd-abcd", advisory.BODY: ""}
        with mock.patch.dict("os.environ", named, clear=True):
            self.assertEqual(advisory.main(["comment-create"]), advisory.REFUSED)

    def test_a_body_the_workflow_never_set_is_a_refusal_too(self) -> None:
        named = {**ENVIRONMENT, advisory.GHSA: "GHSA-abcd-abcd-abcd"}
        with mock.patch.dict("os.environ", named, clear=True):
            self.assertEqual(advisory.main(["comment-create"]), advisory.REFUSED)


class Reporting(unittest.TestCase):
    def test_a_refusal_exits_one_so_the_workflow_can_tell_it_from_a_fault(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.GHSA: "not-an-identifier"}, clear=True):
            self.assertEqual(advisory.main(["get"]), advisory.REFUSED)

    def test_a_capability_the_workflow_under_prepared_exits_three(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertEqual(advisory.main(["get"]), advisory.FAULT)


GHSA = "GHSA-abcd-abcd-abcd"
MARKER = "EMBARGOED-MARKER-DO-NOT-PUBLISH"


def sealed_for(capability: str, identifier: str | None, text: bytes = MARKER.encode()) -> tuple[str, str]:
    """An input sealed to a fresh control key, with the private half that opens it."""
    pair = keypair.generate()
    written = sealed.seal_request(text, recipient.parse(keypair.public_of(pair.private_key)), capability, identifier)
    return written, pair.private_key


class ASealedInput(unittest.TestCase):
    """What the entry point does with an input that arrived encrypted.

    The capability never sees ciphertext: the input is opened here, so a
    capability's own tests stay about the act rather than about the envelope.
    Nothing opened, and nothing recovered from a failure to open, is reported,
    because this run's log is read by everyone.
    """

    def test_an_input_in_the_clear_passes_through_untouched(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertEqual(advisory._opened("an ordinary body", "comment-create", GHSA), ("an ordinary body", False))

    def test_a_sealed_input_is_opened_with_the_control_key(self) -> None:
        written, private = sealed_for("comment-create", GHSA)
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_KEY: private}, clear=True):
            self.assertEqual(advisory._opened(written, "comment-create", GHSA), (MARKER, True))

    def test_a_sealed_input_with_no_control_key_is_refused(self) -> None:
        written, _ = sealed_for("comment-create", GHSA)
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            with self.assertRaises(Refused) as caught:
                advisory._opened(written, "comment-create", GHSA)
            self.assertIn(advisory.CONTROL_KEY, str(caught.exception))

    def test_an_input_sealed_for_another_capability_is_refused(self) -> None:
        written, private = sealed_for("draft-create", None)
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_KEY: private}, clear=True):
            with self.assertRaises(Refused):
                advisory._opened(written, "comment-create", GHSA)

    def test_an_input_sealed_for_another_advisory_is_refused(self) -> None:
        written, private = sealed_for("comment-create", GHSA)
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_KEY: private}, clear=True):
            with self.assertRaises(Refused):
                advisory._opened(written, "comment-create", "GHSA-wxyz-wxyz-wxyz")

    def test_a_sealed_input_that_is_not_text_is_refused_without_quoting_it(self) -> None:
        written, private = sealed_for("comment-create", GHSA, b"\xff\xfe not text")
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_KEY: private}, clear=True):
            with self.assertRaises(Refused) as caught:
                advisory._opened(written, "comment-create", GHSA)
            self.assertNotIn("not text", str(caught.exception))

    def test_no_refusal_quotes_the_ciphertext_either(self) -> None:
        written, _ = sealed_for("comment-create", GHSA)
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            with self.assertRaises(Refused) as caught:
                advisory._opened(written, "comment-create", GHSA)
            self.assertNotIn(written, str(caught.exception))
