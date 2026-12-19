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
