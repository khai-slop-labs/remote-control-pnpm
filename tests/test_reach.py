"""What a listing proved about the token that made it, and what it could not.

The case these exist for: an unapproved token answers 200 and carries only the
published advisories, which is indistinguishable from a repository with no open
reports. Neither is detectable, so what is pinned here is that the result says
so rather than reading as an empty queue.
"""

from __future__ import annotations

import unittest

from fake import advisory
from lib import reach
from lib.states import ANY_STATE, PUBLISHED

OPEN_REPORT = advisory("GHSA-abcd-abcd-abcd", "triage")
LIVE = advisory("GHSA-wxyz-wxyz-wxyz", PUBLISHED)


class WhatProvesReach(unittest.TestCase):
    def test_an_advisory_github_does_not_disclose(self) -> None:
        assessed = reach.assess(ANY_STATE, [OPEN_REPORT])
        self.assertTrue(assessed.proven)
        self.assertFalse(assessed.is_unproven)

    def test_it_proves_reach_even_beside_published_ones(self) -> None:
        self.assertTrue(reach.assess(ANY_STATE, [LIVE, OPEN_REPORT, LIVE]).proven)

    def test_every_non_public_state_counts(self) -> None:
        for state in ("triage", "draft", "closed"):
            with self.subTest(state=state):
                found = [advisory("GHSA-abcd-abcd-abcd", state)]
                self.assertTrue(reach.assess(ANY_STATE, found).proven)


class WhatProvesNothing(unittest.TestCase):
    def test_an_empty_listing(self) -> None:
        """The answer an unapproved token gives, and a quiet repository gives."""
        assessed = reach.assess(ANY_STATE, [])
        self.assertFalse(assessed.proven)
        self.assertTrue(assessed.is_unproven)

    def test_a_listing_of_published_advisories_only(self) -> None:
        """What an unapproved token returns for a public repository.

        It is the more misleading of the two, because a run that reports 37
        advisories does not look like a run that saw nothing.
        """
        self.assertTrue(reach.assess(ANY_STATE, [LIVE, LIVE]).is_unproven)

    def test_the_reason_names_both_causes_and_the_way_to_tell_them_apart(self) -> None:
        reason = reach.assess(ANY_STATE, []).report()["reason"]
        assert isinstance(reason, str)
        self.assertIn("no open reports", reason)
        self.assertIn("public resources", reason)
        self.assertIn("browser", reason)


class WhenProofIsNotAsked(unittest.TestCase):
    def test_a_request_for_published_advisories_proves_nothing_and_is_not_asked_to(self) -> None:
        """It is the one state GitHub discloses, so an empty answer means what it says."""
        assessed = reach.assess(PUBLISHED, [LIVE])
        self.assertFalse(assessed.demanded)
        self.assertFalse(assessed.is_unproven)

    def test_its_record_carries_no_reason_to_act_on(self) -> None:
        self.assertNotIn("reason", reach.assess(PUBLISHED, []).report())

    def test_the_states_that_do_ask_are_every_state_github_keeps_private(self) -> None:
        self.assertEqual(reach.PROVING_STATES, frozenset({ANY_STATE, "triage", "draft", "closed"}))
        self.assertNotIn(PUBLISHED, reach.PROVING_STATES)


class ReadingItBackFromAResult(unittest.TestCase):
    """`unproven_reason` is what the entry point exits on, so it reads the record."""

    def test_a_proven_listing_gives_no_reason(self) -> None:
        reported = {reach.REPORT_KEY: reach.assess(ANY_STATE, [OPEN_REPORT]).report()}
        self.assertIsNone(reach.unproven_reason(reported))

    def test_an_unproven_listing_gives_the_reason(self) -> None:
        reported = {reach.REPORT_KEY: reach.assess(ANY_STATE, []).report()}
        reason = reach.unproven_reason(reported)
        assert reason is not None
        self.assertIn("public resources", reason)

    def test_a_result_that_is_not_a_listing_is_not_asked_for_proof(self) -> None:
        """A get, a write or a fork reports no listing, so there is nothing to prove."""
        self.assertIsNone(reach.unproven_reason({"ghsa_id": "GHSA-abcd-abcd-abcd"}))

    def test_a_record_whose_reason_went_missing_still_gives_one(self) -> None:
        """So an edited or truncated result cannot turn the guard off silently."""
        reported = {reach.REPORT_KEY: {"demanded": True, "proven": False}}
        self.assertEqual(reach.unproven_reason(reported), reach.UNPROVEN_REASON)
