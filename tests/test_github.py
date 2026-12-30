"""A status becomes one of the two errors by whose fault it is."""

from __future__ import annotations

import unittest
from collections.abc import Mapping

from fake import Transport
from lib.errors import Fault, Refused
from lib.github import VERSION, Answer, Client

PATH = "/repos/pnpm/pnpm/security-advisories"
TOKEN = "a-token"


def client(answers: dict[str, tuple[int, object]]) -> tuple[Client, Transport]:
    transport = Transport(answers=answers)
    return Client(token=TOKEN, transport=transport), transport


class Requests(unittest.TestCase):
    def test_a_get_hands_back_the_parsed_body(self) -> None:
        reader, _ = client({f"GET {PATH}": (200, [{"ghsa_id": "GHSA-abcd-abcd-abcd"}])})
        self.assertEqual(reader.get(PATH, "the advisories"), [{"ghsa_id": "GHSA-abcd-abcd-abcd"}])

    def test_a_post_sends_the_payload_as_json(self) -> None:
        reader, transport = client({f"POST {PATH}": (201, {"ghsa_id": "GHSA-abcd-abcd-abcd"})})
        reader.post(PATH, {"summary": "a summary"}, "a draft")
        self.assertEqual(transport.calls[0].body, {"summary": "a summary"})

    def test_every_request_carries_the_token_and_the_pinned_api_version(self) -> None:
        reader, transport = client({f"GET {PATH}": (200, [])})
        reader.get(PATH, "the advisories")
        headers = transport.calls[0].headers
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(headers["X-GitHub-Api-Version"], VERSION)

    def test_a_get_sends_no_content_type_because_it_sends_no_body(self) -> None:
        reader, transport = client({f"GET {PATH}": (200, [])})
        reader.get(PATH, "the advisories")
        self.assertNotIn("Content-Type", transport.calls[0].headers)

    def test_no_content_reads_as_nothing_rather_than_as_an_empty_object(self) -> None:
        reader, _ = client({f"POST {PATH}/cve": (202, None)})
        self.assertIsNone(reader.post(f"{PATH}/cve", {}, "a CVE request"))


class Statuses(unittest.TestCase):
    def test_a_rejected_token_is_a_fault_because_the_workflow_set_it(self) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                reader, _ = client({f"GET {PATH}": (status, {"message": "Bad credentials"})})
                with self.assertRaises(Fault):
                    reader.get(PATH, "the advisories")

    def test_a_missing_advisory_is_a_refusal_because_the_caller_named_it(self) -> None:
        reader, _ = client({f"GET {PATH}": (404, {"message": "Not Found"})})
        with self.assertRaises(Refused):
            reader.get(PATH, "GHSA-abcd-abcd-abcd")

    def test_a_declined_payload_is_a_refusal_and_repeats_what_github_said(self) -> None:
        reader, _ = client({f"POST {PATH}": (422, {"message": "summary is too long"})})
        with self.assertRaises(Refused) as caught:
            reader.post(PATH, {"summary": "x"}, "a draft")
        self.assertIn("summary is too long", str(caught.exception))

    def test_an_outage_is_a_fault(self) -> None:
        reader, _ = client({f"GET {PATH}": (503, {"message": "unavailable"})})
        with self.assertRaises(Fault):
            reader.get(PATH, "the advisories")

    def test_a_success_whose_body_is_not_json_is_a_fault(self) -> None:
        class Broken:
            def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Answer:
                return Answer(status=200, body=b"<html>a proxy said something</html>", headers={})

        reader = Client(token=TOKEN, transport=Broken())
        with self.assertRaises(Fault):
            reader.get(PATH, "the advisories")

    def test_an_error_body_of_an_unexpected_shape_is_reported_by_length_not_by_text(self) -> None:
        reader, _ = client({f"GET {PATH}": (500, ["a list where an error object was expected"])})
        with self.assertRaises(Fault) as caught:
            reader.get(PATH, "the advisories")
        self.assertIn("unexpected shape", str(caught.exception))
        self.assertNotIn("a list where", str(caught.exception))


SEALED_MARKER = "EMBARGOED-MARKER-DO-NOT-PUBLISH"
"""Text that stands for a plaintext opened from a sealed input."""


class WhatIsSaidOfARefusedSealedRequest(unittest.TestCase):
    """GitHub's own words are withheld when the request carried sealed text.

    A validation message can quote the value it declined. Repeating it would put
    the plaintext of a sealed request into a log that anybody reads, which is the
    one thing the sealing was for, and no later edit of a log takes it back.

    The wording is withheld whole rather than searched for the plaintext: a scan
    would have to match text GitHub may have re-encoded, truncated or normalised,
    and a scrubber that usually works reads as a guarantee while being none.
    """

    def test_a_declined_request_in_the_clear_still_reports_what_github_said(self) -> None:
        reader, _ = client({f"POST {PATH}": (422, {"message": f"Body is invalid: {SEALED_MARKER}"})})
        with self.assertRaises(Refused) as caught:
            reader.post(PATH, {"body": "a body"}, "a comment")
        self.assertIn(SEALED_MARKER, str(caught.exception))

    def test_a_declined_sealed_request_does_not(self) -> None:
        reader, _ = client({f"POST {PATH}": (422, {"message": f"Body is invalid: {SEALED_MARKER}"})})
        with self.assertRaises(Refused) as caught:
            reader.post(PATH, {"body": "a body"}, "a comment", confidential=True)
        self.assertNotIn(SEALED_MARKER, str(caught.exception))

    def test_it_still_says_what_happened(self) -> None:
        """Withholding the wording is not withholding the outcome."""
        reader, _ = client({f"POST {PATH}": (422, {"message": f"Body is invalid: {SEALED_MARKER}"})})
        with self.assertRaises(Refused) as caught:
            reader.post(PATH, {"body": "a body"}, "a comment on GHSA-abcd-abcd-abcd", confidential=True)
        self.assertIn("GHSA-abcd-abcd-abcd", str(caught.exception))
        self.assertIn("sealed", str(caught.exception))

    def test_a_token_refusal_of_a_sealed_request_withholds_it_too(self) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                reader, _ = client({f"POST {PATH}": (status, {"message": f"Bad credentials: {SEALED_MARKER}"})})
                with self.assertRaises(Fault) as caught:
                    reader.post(PATH, {"body": "a body"}, "a comment", confidential=True)
                self.assertNotIn(SEALED_MARKER, str(caught.exception))

    def test_an_unexpected_status_on_a_sealed_request_withholds_it_too(self) -> None:
        reader, _ = client({f"POST {PATH}": (500, {"message": f"Server error: {SEALED_MARKER}"})})
        with self.assertRaises(Fault) as caught:
            reader.patch(PATH, {"summary": "a summary"}, "an advisory", confidential=True)
        self.assertNotIn(SEALED_MARKER, str(caught.exception))

    def test_a_sealed_request_that_succeeds_is_read_as_any_other_is(self) -> None:
        reader, _ = client({f"POST {PATH}": (201, {"id": 1})})
        self.assertEqual(reader.post(PATH, {"body": "a body"}, "a comment", confidential=True), {"id": 1})
