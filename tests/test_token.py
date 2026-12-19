"""What an answer's headers establish about the token that made it."""

from __future__ import annotations

import unittest

from fake import Transport
from lib.errors import Fault, Refused
from lib.github import Client
from lib.token import (
    ADVISORY_SCOPES,
    CLASSIC,
    IMPLIED_BY_WIDE,
    SCOPES_HEADER,
    UNSCOPED,
    WIDE,
    classify,
    require_accepted,
)

PATH = "/repos/pnpm/pnpm/security-advisories"


def headers(scopes: str) -> dict[str, str]:
    return {"X-OAuth-Scopes": scopes, "Content-Type": "application/json"}


class AnAnswerThatReportsNoScopes(unittest.TestCase):
    """A token whose reach the answer says nothing about."""

    def test_a_missing_header_names_no_scope(self) -> None:
        self.assertEqual(classify({}).kind, UNSCOPED)

    def test_an_empty_header_names_no_scope(self) -> None:
        self.assertEqual(classify(headers("")).kind, UNSCOPED)

    def test_a_header_of_only_separators_names_no_scope(self) -> None:
        self.assertEqual(classify(headers(" , ")).kind, UNSCOPED)

    def test_it_holds_no_scope_and_so_reaches_nothing_beyond_its_permissions(self) -> None:
        token = classify({})
        self.assertEqual(token.scopes, frozenset())
        self.assertFalse(token.is_wide)
        self.assertEqual(token.excess, frozenset())


class AnAnswerThatReportsScopes(unittest.TestCase):
    """A classic token, whose scopes GitHub names in full."""

    def test_it_is_classic(self) -> None:
        self.assertEqual(classify(headers(WIDE)).kind, CLASSIC)

    def test_the_repository_wide_scope_is_reported_as_wide(self) -> None:
        self.assertTrue(classify(headers(WIDE)).is_wide)

    def test_an_advisory_only_scope_is_not_wide(self) -> None:
        for scope in sorted(ADVISORY_SCOPES):
            with self.subTest(scope=scope):
                self.assertFalse(classify(headers(scope)).is_wide)

    def test_the_scopes_are_read_apart_from_one_another(self) -> None:
        token = classify(headers("repo, gist, delete_repo"))
        self.assertEqual(token.scopes, frozenset({"repo", "gist", "delete_repo"}))

    def test_the_header_is_found_whatever_case_it_was_sent_in(self) -> None:
        for spelling in ("X-OAuth-Scopes", "x-oauth-scopes", "X-OAUTH-SCOPES"):
            with self.subTest(header=spelling):
                self.assertEqual(classify({spelling: WIDE}).kind, CLASSIC)

    def test_the_constant_naming_the_header_is_the_one_it_is_looked_up_by(self) -> None:
        self.assertEqual(SCOPES_HEADER, SCOPES_HEADER.lower())


class WhatAScopeSetIsAcceptedAs(unittest.TestCase):
    def test_a_token_reporting_nothing_is_accepted(self) -> None:
        self.assertEqual(require_accepted({}).kind, UNSCOPED)

    def test_an_advisory_only_token_is_accepted(self) -> None:
        self.assertEqual(require_accepted(headers("repository_advisories:write")).kind, CLASSIC)

    def test_the_wide_scope_is_accepted_because_the_endpoints_name_it(self) -> None:
        self.assertTrue(require_accepted(headers(WIDE)).is_wide)

    def test_the_wide_scope_is_accepted_beside_what_github_documents_it_as_holding(self) -> None:
        """Ticking one box can answer with its children listed, which is not excess."""
        reported = ", ".join([WIDE, *sorted(IMPLIED_BY_WIDE)])
        self.assertTrue(require_accepted(headers(reported)).is_wide)

    def test_a_scope_no_capability_uses_is_refused(self) -> None:
        with self.assertRaises(Refused) as refusal:
            require_accepted(headers("repo, delete_repo"))
        self.assertIn("delete_repo", str(refusal.exception))

    def test_the_refusal_names_every_such_scope_and_no_other(self) -> None:
        with self.assertRaises(Refused) as refusal:
            require_accepted(headers("repo, admin:org, delete_repo, workflow"))
        said = str(refusal.exception)
        for named in ("admin:org", "delete_repo", "workflow"):
            with self.subTest(scope=named):
                self.assertIn(named, said)

    def test_the_refusal_says_what_to_hold_instead(self) -> None:
        with self.assertRaises(Refused) as refusal:
            require_accepted(headers("gist"))
        self.assertIn("repository_advisories:write", str(refusal.exception))


class WhatARunReportsOfIt(unittest.TestCase):
    def test_it_names_the_kind_and_whether_the_reach_is_wide(self) -> None:
        self.assertEqual(classify(headers(WIDE)).report(), {"kind": CLASSIC, "wide": True})

    def test_it_names_no_scope_it_was_granted(self) -> None:
        """This repository is public; a result listing them would price the secret."""
        reported = classify(headers("repo, repo:status, public_repo")).report()
        for value in reported.values():
            with self.subTest(value=value):
                self.assertNotIn("repo", str(value))


class AClientMeetingSuchATokenMidRun(unittest.TestCase):
    def test_it_refuses_at_the_first_answer_that_reports_an_unused_scope(self) -> None:
        transport = Transport(answers={f"GET {PATH}": (200, [])}, reports=headers("repo, delete_repo"))
        with self.assertRaises(Refused) as refusal:
            Client(token="a-token", transport=transport).get(PATH, "the advisories")
        self.assertIn("delete_repo", str(refusal.exception))

    def test_it_records_what_each_answer_reported_for_the_run_to_report_in_turn(self) -> None:
        transport = Transport(answers={f"GET {PATH}": (200, [])}, reports=headers(WIDE))
        client = Client(token="a-token", transport=transport)
        client.get(PATH, "the advisories")
        self.assertEqual([seen.report() for seen in client.seen], [{"kind": CLASSIC, "wide": True}])

    def test_a_failed_request_is_diagnosed_by_its_status_rather_than_by_a_scope(self) -> None:
        """A 401 says the token was refused, which is more than its scopes would."""
        transport = Transport(
            answers={f"GET {PATH}": (401, {"message": "Bad credentials"})},
            reports=headers("repo, delete_repo"),
        )
        with self.assertRaises(Fault) as fault:
            Client(token="a-token", transport=transport).get(PATH, "the advisories")
        self.assertIn("Bad credentials", str(fault.exception))


if __name__ == "__main__":
    unittest.main()
