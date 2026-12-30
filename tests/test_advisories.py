"""What the remote control will and will not do.

The three refusals these pin are the reason the repository exists: no write
carries a state, a published advisory is not written to, and a CVE is requested
only for an advisory GitHub has already disclosed.
"""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr

from fake import Transport, advisory
from lib import reach, token
from lib.advisories import COMMENT_FIELDS, FORK_FIELDS, PER_PAGE, WRITABLE, Capabilities
from lib.errors import Fault, Refused
from lib.github import Client

REPOSITORY = "pnpm/pnpm"
BASE = f"/repos/{REPOSITORY}/security-advisories"
DRAFT = "GHSA-abcd-abcd-abcd"
LIVE = "GHSA-wxyz-wxyz-wxyz"


def capabilities(
    answers: dict[str, tuple[int, object]],
    *,
    private: bool = True,
    reports: dict[str, str] | None = None,
    links: dict[str, str] | None = None,
) -> Capabilities:
    return Capabilities(
        client=Client(
            token="a-token",
            transport=Transport(answers=answers, reports=reports or {}, links=links or {}),
        ),
        repository=REPOSITORY,
        control_is_private=private,
    )


AFTER = "Y3Vyc29yOnYyOpHOAAdaYQ%3D%3D"
"""A cursor of the shape GitHub's own next link carries, percent-encoding included."""


def page(state: str | None = None, cursor: str | None = None) -> str:
    """The key a listing's request answers under, as the fake transport sees it."""
    asked = [f"per_page={PER_PAGE}"]
    if state:
        asked.append(f"state={state}")
    if cursor:
        asked.append(f"after={cursor}")
    return f"GET {BASE}?{'&'.join(asked)}"


def links_to(cursor: str) -> str:
    """A `Link` header naming `cursor` as the page after this one."""
    return f'<{BASE}?per_page={PER_PAGE}&after={cursor}>; rel="next", <{BASE}?per_page=1>; rel="first"'


class NoWriteCarriesAState(unittest.TestCase):
    """A state is set by the capability named for it and never by a payload.

    Publishing and closing each set one. What these hold is that neither is
    reachable by a field, so a dispatch that can write text cannot reach a
    state by naming it.
    """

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

    def test_publishing_asks_for_the_identifier_twice(self) -> None:
        """A form holding the last dispatch's identifier is one click from the wrong advisory."""
        transport = Transport(answers={})
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        with self.assertRaises(Refused) as caught:
            subject.publish(DRAFT, confirmed=LIVE)
        self.assertIn("twice", str(caught.exception))
        self.assertEqual(transport.calls, [], "it asked GitHub something before checking")

    def test_a_closed_advisory_is_not_published_from_here(self) -> None:
        """Closing declined the report, so reversing it belongs where it was closed."""
        subject = capabilities({f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "closed"))})
        with self.assertRaises(Refused) as caught:
            subject.publish(DRAFT, confirmed=DRAFT)
        self.assertIn("closed", str(caught.exception))

    def test_an_advisory_github_has_published_is_reported_rather_than_patched(self) -> None:
        transport = Transport(answers={f"GET {BASE}/{LIVE}": (200, advisory(LIVE, "published"))})
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        )
        self.assertIs(subject.publish(LIVE, confirmed=LIVE)["published"], False)
        self.assertEqual(transport.paths(), [f"GET {BASE}/{LIVE}"])

    def test_an_unpublished_report_is_published_and_the_capability_sets_the_state(self) -> None:
        for state in ("triage", "draft"):
            with self.subTest(state=state):
                transport = Transport(
                    answers={
                        f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, state)),
                        f"PATCH {BASE}/{DRAFT}": (200, advisory(DRAFT, "published")),
                    }
                )
                subject = Capabilities(
                    client=Client(token="a-token", transport=transport),
                    repository=REPOSITORY,
                    control_is_private=True,
                )
                reported = subject.publish(DRAFT, confirmed=DRAFT)
                patch = [call for call in transport.calls if call.method == "PATCH"]
                self.assertEqual([call.body for call in patch], [{"state": "published"}])
                self.assertIs(reported["published"], True, "a caller cannot tell that it published")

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
        subject = capabilities({page(): (200, [advisory(DRAFT, "triage")])})
        reported = subject.list(None)
        self.assertEqual(reported["repository"], REPOSITORY)
        self.assertEqual(reported["state"], "any")
        self.assertEqual(reported["count"], 1)

    def test_a_state_narrows_the_request(self) -> None:
        transport = Transport(answers={page("triage"): (200, [])})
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

    def test_it_says_whether_the_token_was_shown_a_report(self) -> None:
        """A listing carrying an open report has proved the token can see one."""
        subject = capabilities({page(): (200, [advisory(DRAFT, "triage")])})
        record = subject.list(None)[reach.REPORT_KEY]
        assert isinstance(record, dict)
        self.assertTrue(record["proven"])

    def test_a_listing_of_published_advisories_only_proves_nothing(self) -> None:
        """The answer an unapproved token gives for a public repository.

        Without this the record reads as a repository with no open reports, and
        an agent triaging the queue stops looking.
        """
        subject = capabilities({page(): (200, [advisory(LIVE, "published")])})
        reported = subject.list(None)
        self.assertEqual(reported["count"], 1)
        record = reported[reach.REPORT_KEY]
        assert isinstance(record, dict)
        self.assertFalse(record["proven"])
        self.assertTrue(record["demanded"])

    def test_an_empty_listing_proves_nothing_either(self) -> None:
        subject = capabilities({page(): (200, [])})
        record = subject.list(None)[reach.REPORT_KEY]
        assert isinstance(record, dict)
        self.assertFalse(record["proven"])

    def test_a_request_for_published_advisories_is_not_asked_for_proof(self) -> None:
        subject = capabilities({page("published"): (200, [advisory(LIVE, "published")])})
        record = subject.list("published")[reach.REPORT_KEY]
        assert isinstance(record, dict)
        self.assertFalse(record["demanded"])

    def test_the_proof_survives_a_cut_because_it_names_no_embargoed_field(self) -> None:
        """A public control repository cuts each advisory and keeps the proof.

        The guard has to work in exactly the mode that cuts, since that is the
        mode this repository runs in.
        """
        transport = Transport(answers={page(): (200, [advisory(DRAFT, "triage")])})
        subject = Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=False,
        )
        record = subject.list(None)[reach.REPORT_KEY]
        assert isinstance(record, dict)
        self.assertTrue(record["proven"])

    def test_a_full_page_is_followed_by_the_next_one(self) -> None:
        full = [advisory(DRAFT, "triage") for _ in range(PER_PAGE)]
        subject = capabilities(
            {page(): (200, full), page(cursor=AFTER): (200, [advisory(LIVE, "published")])},
            links={page(): links_to(AFTER)},
        )
        self.assertEqual(subject.list(None)["count"], PER_PAGE + 1)


class HowAListingFindsItsPages(unittest.TestCase):
    """The endpoint pages by cursor, and a page's own length settles nothing.

    A `page` number on it is answered with the first page again, so counting
    pages re-read one page ten times and then called a repository with 37
    advisories too large to list.
    """

    def test_no_request_counts_pages(self) -> None:
        transport = Transport(answers={page(): (200, [advisory(DRAFT, "triage")])})
        Capabilities(
            client=Client(token="a-token", transport=transport),
            repository=REPOSITORY,
            control_is_private=True,
        ).list(None)
        for asked in transport.paths():
            with self.subTest(request=asked):
                self.assertNotIn("page=", asked.replace("per_page=", ""))

    def test_a_full_page_with_no_next_link_ends_the_listing(self) -> None:
        full = [advisory(DRAFT, "triage") for _ in range(PER_PAGE)]
        subject = capabilities({page(): (200, full)})
        self.assertEqual(subject.list(None)["count"], PER_PAGE)

    def test_a_short_page_with_a_next_link_is_followed(self) -> None:
        subject = capabilities(
            {page(): (200, [advisory(DRAFT, "triage")]), page(cursor=AFTER): (200, [advisory(LIVE, "published")])},
            links={page(): links_to(AFTER)},
        )
        self.assertEqual(subject.list(None)["count"], 2)

    def test_a_cursor_github_already_named_is_a_fault_rather_than_a_loop(self) -> None:
        subject = capabilities(
            {page(): (200, [advisory(DRAFT, "triage")]), page(cursor=AFTER): (200, [advisory(LIVE, "triage")])},
            links={page(): links_to(AFTER), page(cursor=AFTER): links_to(AFTER)},
        )
        with self.assertRaises(Fault) as caught:
            subject.list(None)
        self.assertIn("already named", str(caught.exception))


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
        subject = capabilities({page(): (200, [advisory(DRAFT, "triage"), advisory(LIVE, "published")])}, private=False)
        listed = subject.list(None)["advisories"]
        assert isinstance(listed, list)
        self.assertNotIn("summary", listed[0])
        self.assertIn("summary", listed[1])


FORK = {
    "full_name": f"pnpm/pnpm-ghsa-{DRAFT.removeprefix('GHSA-')}",
    "html_url": f"https://github.com/pnpm/pnpm-ghsa-{DRAFT.removeprefix('GHSA-')}",
    "clone_url": f"https://github.com/pnpm/pnpm-ghsa-{DRAFT.removeprefix('GHSA-')}.git",
    "private": True,
    "default_branch": "main",
}


def with_transport(answers: dict[str, tuple[int, object]], *, private: bool = True) -> tuple[Capabilities, Transport]:
    """The capabilities and the transport they used, for a test that reads the calls."""
    transport = Transport(answers=answers)
    subject = Capabilities(
        client=Client(token="a-token", transport=transport),
        repository=REPOSITORY,
        control_is_private=private,
    )
    return subject, transport


class TemporaryPrivateFork(unittest.TestCase):
    def test_a_fork_the_advisory_already_has_is_reported_without_asking_for_another(self) -> None:
        subject, transport = with_transport(
            {f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage", private_fork=FORK))}
        )
        reported = subject.create_fork(DRAFT)
        self.assertIs(reported["started"], False)
        self.assertEqual(reported["clone_url"], FORK["clone_url"])
        self.assertNotIn(f"POST {BASE}/{DRAFT}/forks", transport.paths())

    def test_one_is_started_for_an_advisory_that_has_none(self) -> None:
        subject, transport = with_transport(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"POST {BASE}/{DRAFT}/forks": (202, FORK),
            }
        )
        reported = subject.create_fork(DRAFT)
        self.assertIs(reported["started"], True)
        self.assertEqual(reported["full_name"], FORK["full_name"])
        self.assertIn(f"POST {BASE}/{DRAFT}/forks", transport.paths())

    def test_every_shape_github_leaves_undocumented_reads_as_no_fork(self) -> None:
        undocumented: tuple[object, ...] = (None, {}, {"id": 1}, "a string", [])
        for value in undocumented:
            with self.subTest(private_fork=value):
                subject, transport = with_transport(
                    {
                        f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage", private_fork=value)),
                        f"POST {BASE}/{DRAFT}/forks": (202, FORK),
                    }
                )
                subject.create_fork(DRAFT)
                self.assertIn(f"POST {BASE}/{DRAFT}/forks", transport.paths())

    def test_a_fork_that_is_not_private_is_a_fault_and_nothing_is_said_about_it(self) -> None:
        subject, _ = with_transport(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"POST {BASE}/{DRAFT}/forks": (202, {**FORK, "private": False}),
            }
        )
        with self.assertRaises(Fault) as caught:
            subject.create_fork(DRAFT)
        self.assertNotIn(str(FORK["clone_url"]), str(caught.exception))

    def test_an_answer_with_no_repository_says_the_fork_is_still_being_made(self) -> None:
        subject, _ = with_transport(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"POST {BASE}/{DRAFT}/forks": (202, None),
            }
        )
        reported = subject.create_fork(DRAFT)
        self.assertIs(reported["started"], True)
        self.assertIn("asynchronous", str(reported["note"]))

    def test_the_location_is_reported_even_from_a_public_run(self) -> None:
        """No field of a fork names the defect, and its name holds only the identifier.

        The identifier is open already, and the fork itself is private, so a
        public run may say where it is. Cutting it would leave the capability
        useless in the mode this repository is actually in.
        """
        subject, _ = with_transport(
            {f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage", private_fork=FORK))}, private=False
        )
        reported = subject.create_fork(DRAFT)
        self.assertEqual(reported["html_url"], FORK["html_url"])
        self.assertNotIn("summary", reported)

    def test_it_reports_nothing_of_the_fork_beyond_the_listed_fields(self) -> None:
        subject, _ = with_transport(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"POST {BASE}/{DRAFT}/forks": (202, {**FORK, "description": "pnpm's own description"}),
            }
        )
        reported = subject.create_fork(DRAFT)
        self.assertEqual(set(reported) - {"ghsa_id", "started"}, set(FORK_FIELDS))


COMMENT = {
    "id": 1138,
    "html_url": f"https://github.com/pnpm/pnpm/security/advisories/{DRAFT}#advisorycomment-1138",
    "created_at": "2026-12-22T00:00:00Z",
    "updated_at": "2026-12-22T00:00:00Z",
    "body": "The fix has not landed on every supported line yet",
    "user": {"login": "someone"},
    "author_association": "COLLABORATOR",
}
"""A comment of the shape GitHub returns, carrying the fields a test reads."""

COMMENTS = f"{BASE}/{DRAFT}/comments"


class CommentsOnAnAdvisory(unittest.TestCase):
    """Answering a report, which is neither a write to the advisory nor a disclosure.

    A comment on an unpublished advisory is internal: GitHub hands a read-only
    caller an empty list for one. So the comment discloses nothing, and the
    capability refuses neither a published advisory nor an unpublished one.
    What the dispatch discloses is a separate matter, and the workflow's input
    is where that is said.
    """

    def test_the_body_reaches_github_as_the_one_field_the_endpoint_takes(self) -> None:
        subject, transport = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        subject.create_comment(DRAFT, "a comment")
        self.assertEqual(transport.calls[-1].body, {"body": "a comment"})

    def test_it_asks_for_nothing_before_commenting(self) -> None:
        """One request. Nothing about the advisory changes what a comment may say."""
        subject, transport = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        subject.create_comment(DRAFT, "a comment")
        self.assertEqual(transport.paths(), [f"POST {COMMENTS}"])

    def test_an_empty_body_is_refused_before_any_request(self) -> None:
        subject, transport = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        with self.assertRaises(Refused):
            subject.create_comment(DRAFT, "")
        self.assertEqual(transport.paths(), [])

    def test_a_body_of_whitespace_is_refused_too(self) -> None:
        """There is no DELETE for a comment, so an empty one cannot be taken back."""
        subject, transport = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        for blank in (" ", "\n", "\t\n "):
            with self.subTest(body=repr(blank)):
                with self.assertRaises(Refused):
                    subject.create_comment(DRAFT, blank)
        self.assertEqual(transport.paths(), [])

    def test_a_published_advisory_is_commented_on_rather_than_refused(self) -> None:
        """A write is refused on one because its text feeds scanners; this is not its text."""
        subject, _ = with_transport({f"POST {BASE}/{LIVE}/comments": (201, COMMENT)})
        reported = subject.create_comment(LIVE, "a comment")
        self.assertIs(reported["created"], True)

    def test_it_reports_the_comment_and_the_advisory_and_not_the_body(self) -> None:
        subject, _ = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        reported = subject.create_comment(DRAFT, str(COMMENT["body"]))
        self.assertEqual(reported["ghsa_id"], DRAFT)
        self.assertEqual(reported["id"], COMMENT["id"])
        self.assertNotIn("body", reported)

    def test_it_reports_nothing_of_the_comment_beyond_the_listed_fields(self) -> None:
        subject, _ = with_transport({f"POST {COMMENTS}": (201, COMMENT)})
        reported = subject.create_comment(DRAFT, "a comment")
        self.assertEqual(set(reported) - {"ghsa_id", "created"}, set(COMMENT_FIELDS))

    def test_the_body_is_withheld_from_a_private_run_too(self) -> None:
        """The dispatcher wrote it and holds it. Reporting it back is disclosure for nothing."""
        subject, _ = with_transport({f"POST {COMMENTS}": (201, COMMENT)}, private=True)
        self.assertNotIn("body", subject.create_comment(DRAFT, "a comment"))

    def test_the_location_is_reported_from_a_public_run(self) -> None:
        """No field reported names the defect, and the identifier is open already."""
        subject, _ = with_transport({f"POST {COMMENTS}": (201, COMMENT)}, private=False)
        reported = subject.create_comment(DRAFT, "a comment")
        self.assertEqual(reported["html_url"], COMMENT["html_url"])

    def test_an_answer_that_is_not_a_comment_still_says_the_comment_was_created(self) -> None:
        """It exists and nothing deletes it, so a report reading as failure would double it."""
        unexpected: tuple[object, ...] = (None, [], "created")
        for answered in unexpected:
            with self.subTest(answer=answered):
                subject, _ = with_transport({f"POST {COMMENTS}": (201, answered)})
                reported = subject.create_comment(DRAFT, "a comment")
                self.assertIs(reported["created"], True)
                self.assertIn("delete", str(reported["note"]))

    def test_a_comment_record_is_not_put_through_the_advisory_projection(self) -> None:
        """It carries no `state` and no `ghsa_id`, which that projection reads and requires."""
        subject, _ = with_transport({f"POST {COMMENTS}": (201, COMMENT)}, private=False)
        reported = subject.create_comment(DRAFT, "a comment")
        self.assertNotIn("sealed", reported)
        self.assertNotIn("redacted", reported)


class WhatTheListingSaysOfTheToken(unittest.TestCase):
    """A listing reports the kind beside what it proved, because the two are read together.

    Which causes an unproven listing leaves open depends on the kind: a token
    reported as classic named a scope, so it is not one awaiting an owner's
    approval.
    """

    def test_a_listing_reports_a_classic_token_as_classic_and_wide(self) -> None:
        subject = capabilities({page(): (200, [])}, reports={"X-OAuth-Scopes": "repo"})
        self.assertEqual(subject.list(None)["token"], {"kind": token.CLASSIC, "wide": True})

    def test_a_listing_reports_an_answer_naming_no_scope_as_unscoped(self) -> None:
        subject = capabilities({page(): (200, [])})
        self.assertEqual(subject.list(None)["token"], {"kind": token.UNSCOPED, "wide": False})

    def test_an_advisory_only_classic_token_is_not_reported_as_wide(self) -> None:
        subject = capabilities({page(): (200, [])}, reports={"X-OAuth-Scopes": "repository_advisories:write"})
        self.assertEqual(subject.list(None)["token"], {"kind": token.CLASSIC, "wide": False})

    def test_the_report_names_no_scope_the_token_was_granted(self) -> None:
        """This repository is public, so a result enumerating them prices the secret."""
        subject = capabilities({page(): (200, [])}, reports={"X-OAuth-Scopes": "repo, repo:status"})
        self.assertNotIn("repo", str(subject.list(None)["token"]))

    def test_a_listing_made_with_a_scope_no_capability_uses_is_refused(self) -> None:
        subject = capabilities({page(): (200, [])}, reports={"X-OAuth-Scopes": "repo, delete_repo"})
        with self.assertRaises(Refused) as refusal:
            subject.list(None)
        self.assertIn("delete_repo", str(refusal.exception))


MARKER = "EMBARGOED-MARKER-DO-NOT-PUBLISH"
"""Text standing for a plaintext that arrived sealed and must not be reported."""

ECHOED = {"message": f"Validation failed: {MARKER}"}
"""An answer of the shape GitHub gives when it quotes back what it declined."""


class NothingASealedRequestCarriedIsReported(unittest.TestCase):
    """The plaintext of a sealed input reaches GitHub and no log.

    This is the risk the sealing is spent on. The key can be handled perfectly
    and the scheme is still worthless if one error path quotes what it was given,
    because a run's log is public, permanent, and read by whoever cares to. So
    every way out of a capability is asked the same question, for each of the
    three inputs that can carry an advisory's own text.
    """

    def test_a_comment_refused_by_github_reports_none_of_it(self) -> None:
        subject, _ = with_transport({f"POST {BASE}/{DRAFT}/comments": (422, ECHOED)})
        with self.assertRaises(Refused) as caught:
            subject.create_comment(DRAFT, MARKER, confidential=True)
        self.assertNotIn(MARKER, str(caught.exception))

    def test_a_draft_refused_by_github_reports_none_of_it(self) -> None:
        subject, _ = with_transport({f"POST {BASE}": (422, ECHOED)})
        with self.assertRaises(Refused) as caught:
            subject.create_draft({"summary": MARKER}, confidential=True)
        self.assertNotIn(MARKER, str(caught.exception))

    def test_an_edit_refused_by_github_reports_none_of_it(self) -> None:
        subject, _ = with_transport(
            {
                f"GET {BASE}/{DRAFT}": (200, advisory(DRAFT, "triage")),
                f"PATCH {BASE}/{DRAFT}": (422, ECHOED),
            }
        )
        with self.assertRaises(Refused) as caught:
            subject.update(DRAFT, {"summary": MARKER}, confidential=True)
        self.assertNotIn(MARKER, str(caught.exception))

    def test_the_narration_of_a_sealed_comment_holds_none_of_it(self) -> None:
        """stderr is in the same log stdout is, so it is held to the same rule."""
        subject, _ = with_transport({f"POST {BASE}/{DRAFT}/comments": (201, COMMENT)})
        narration = io.StringIO()
        with redirect_stderr(narration):
            subject.create_comment(DRAFT, MARKER, confidential=True)
        self.assertNotIn(MARKER, narration.getvalue())

    def test_the_result_of_a_sealed_comment_holds_none_of_it(self) -> None:
        subject, _ = with_transport({f"POST {BASE}/{DRAFT}/comments": (201, COMMENT)})
        reported = subject.create_comment(DRAFT, MARKER, confidential=True)
        self.assertNotIn(MARKER, repr(reported))

    def test_github_still_receives_the_plaintext_it_is_meant_to(self) -> None:
        """Withholding it from the log is the point; withholding it from GitHub is not."""
        subject, transport = with_transport({f"POST {BASE}/{DRAFT}/comments": (201, COMMENT)})
        subject.create_comment(DRAFT, MARKER, confidential=True)
        self.assertEqual(transport.calls[-1].body, {"body": MARKER})

    def test_an_input_in_the_clear_is_not_treated_as_sealed(self) -> None:
        """Its text is already public, and GitHub's wording is worth more than silence."""
        subject, _ = with_transport({f"POST {BASE}/{DRAFT}/comments": (422, ECHOED)})
        with self.assertRaises(Refused) as caught:
            subject.create_comment(DRAFT, "a body typed in the clear")
        self.assertIn(MARKER, str(caught.exception))
