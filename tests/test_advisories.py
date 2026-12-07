"""What the remote control will and will not do.

The three refusals these pin are the reason the repository exists: no write
carries a state, a published advisory is not written to, and a CVE is requested
only for an advisory GitHub has already disclosed.
"""

from __future__ import annotations

import unittest

from fake import Transport, advisory
from lib.advisories import PER_PAGE, WRITABLE, Capabilities
from lib.errors import Refused
from lib.github import Client

REPOSITORY = "pnpm/pnpm"
BASE = f"/repos/{REPOSITORY}/security-advisories"
DRAFT = "GHSA-abcd-abcd-abcd"
LIVE = "GHSA-wxyz-wxyz-wxyz"


def capabilities(answers: dict[str, tuple[int, object]], *, private: bool = True) -> Capabilities:
    return Capabilities(
        client=Client(token="a-token", transport=Transport(answers=answers)),
        repository=REPOSITORY,
        control_is_private=private,
    )


def page(number: int, state: str | None = None) -> str:
    query = f"?per_page={PER_PAGE}&page={number}" + (f"&state={state}" if state else "")
    return f"GET {BASE}{query}"


class NothingPublishes(unittest.TestCase):
    def test_state_is_not_a_field_a_write_may_carry(self) -> None:
        self.assertNotIn("state", WRITABLE)

    def test_a_write_carrying_a_state_is_refused_before_any_request(self) -> None:
        subject = capabilities({})
        with self.assertRaises(Refused) as caught:
            subject.update(DRAFT, {"state": "published"})
        self.assertIn("may not carry state", str(caught.exception))

    def test_a_draft_carrying_a_state_is_refused_too(self) -> None:
        with self.assertRaises(Refused):
            capabilities({}).create_draft({"summary": "a summary", "state": "published"})

    def test_a_field_nobody_listed_is_refused_rather_than_passed_through(self) -> None:
        with self.assertRaises(Refused) as caught:
            capabilities({}).update(DRAFT, {"withdrawn_at": "2026-12-01T00:00:00Z"})
        self.assertIn("withdrawn_at", str(caught.exception))


class PublishedAdvisoriesAreNotWritten(unittest.TestCase):
    def test_an_edit_of_a_published_advisory_is_refused(self) -> None:
        subject = capabilities({f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published"))})
        with self.assertRaises(Refused) as caught:
            subject.update(LIVE, {"summary": "a correction"})
        self.assertIn("by hand", str(caught.exception))

    def test_closing_a_published_advisory_is_refused(self) -> None:
        subject = capabilities({f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published"))})
        with self.assertRaises(Refused):
            subject.close(LIVE)

    def test_an_unpublished_advisory_is_edited(self) -> None:
        subject = capabilities(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"PATCH {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage", summary="a correction")),
            }
        )
        self.assertEqual(subject.update(DRAFT, {"summary": "a correction"})["summary"], "a correction")

    def test_closing_an_unpublished_advisory_sets_the_closed_state_itself(self) -> None:
        transport = Transport(
            answers={
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"PATCH {BASE}/{DRAFT}": (200, advisory(DRAFT, "closed")),
            }
        )
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        subject.close(DRAFT)
        patched = [call for call in transport.calls if call.method == "PATCH"]
        self.assertEqual(patched[0].body, {"state": "closed"})

    def test_a_write_that_changes_nothing_is_refused_before_any_request(self) -> None:
        with self.assertRaises(Refused):
            capabilities({}).update(DRAFT, {})


class CveRequests(unittest.TestCase):
    def test_refused_for_an_advisory_github_has_not_published(self) -> None:
        for state in ("triage", "draft", "closed"):
            with self.subTest(state=state):
                subject = capabilities({f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, state))})
                with self.assertRaises(Refused) as caught:
                    subject.request_cve(DRAFT)
                self.assertIn("published", str(caught.exception))

    def test_sent_for_a_published_advisory(self) -> None:
        transport = Transport(
            answers={
                f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published", cve_id=None)),
                f"POST {BASE}/{LIVE}/cve": (202, None),
            }
        )
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        reported = subject.request_cve(LIVE)
        self.assertIs(reported["requested"], True)
        self.assertIn(f"POST {BASE}/{LIVE}/cve", transport.paths())

    def test_an_advisory_that_already_has_one_is_reported_without_asking_again(self) -> None:
        transport = Transport(
            answers={f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published", cve_id="CVE-2026-0001"))}
        )
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        reported = subject.request_cve(LIVE)
        self.assertEqual(reported["cve_id"], "CVE-2026-0001")
        self.assertIs(reported["requested"], False)
        self.assertNotIn(f"POST {BASE}/{LIVE}/cve", transport.paths())


class Listing(unittest.TestCase):
    def test_reports_the_repository_the_state_and_the_count(self) -> None:
        subject = capabilities({page(1): (200, [advisory(DRAFT, "triage")])})
        reported = subject.list(None)
        self.assertEqual(reported["repository"], REPOSITORY)
        self.assertEqual(reported["state"], "any")
        self.assertEqual(reported["count"], 1)

    def test_a_state_narrows_the_request(self) -> None:
        transport = Transport(answers={page(1, "triage"): (200, [])})
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        subject.list("triage")
        self.assertIn("state=triage", transport.paths()[0])

    def test_an_unknown_state_is_refused_and_the_states_are_named(self) -> None:
        with self.assertRaises(Refused) as caught:
            capabilities({}).list("sideways")
        self.assertIn("triage", str(caught.exception))

    def test_a_full_page_is_followed_by_the_next_one(self) -> None:
        full = [advisory(DRAFT, "triage") for _ in range(PER_PAGE)]
        subject = capabilities({page(1): (200, full), page(2): (200, [advisory(LIVE, "published")])})
        self.assertEqual(subject.list(None)["count"], PER_PAGE + 1)


class Draft(unittest.TestCase):
    def test_a_draft_needs_a_summary(self) -> None:
        with self.assertRaises(Refused) as caught:
            capabilities({}).create_draft({"description": "the write-up"})
        self.assertIn("summary", str(caught.exception))

    def test_a_draft_is_created_and_reported(self) -> None:
        subject = capabilities({f"POST {BASE}": (201, advisory(DRAFT, "draft"))})
        self.assertEqual(subject.create_draft({"summary": "a summary"})["ghsa_id"], DRAFT)


class Reporting(unittest.TestCase):
    def test_a_public_control_repository_cuts_an_embargoed_record(self) -> None:
        subject = capabilities({f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage"))}, private=False)
        self.assertNotIn("summary", subject.get(DRAFT))

    def test_a_public_control_repository_passes_a_published_record_whole(self) -> None:
        subject = capabilities({f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published"))}, private=False)
        self.assertIn("summary", subject.get(LIVE))

    def test_a_listing_is_cut_record_by_record(self) -> None:
        subject = capabilities(
            {page(1): (200, [advisory(DRAFT, "triage"), advisory(LIVE, "published")])}, private=False
        )
        listed = subject.list(None)["advisories"]
        assert isinstance(listed, list)
        self.assertNotIn("summary", listed[0])
        self.assertIn("summary", listed[1])
