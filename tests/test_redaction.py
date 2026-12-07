"""What an advisory may say in a log that is not private.

The two facts that let a record through are the control repository being
private and the advisory being published. Neither is a dispatch input, so the
cases below are the whole decision.
"""

from __future__ import annotations

import unittest

from lib.redaction import OPEN_FIELDS, REDACTED_NOTE, is_published, project, was_redacted

EMBARGOED: dict[str, object] = {
    "ghsa_id": "GHSA-abcd-abcd-abcd",
    "state": "triage",
    "created_at": "2026-12-01T00:00:00Z",
    "updated_at": "2026-12-02T00:00:00Z",
    "html_url": "https://github.com/pnpm/pnpm/security/advisories/GHSA-abcd-abcd-abcd",
    "summary": "Arbitrary code execution through a crafted manifest",
    "description": "The reporter's write-up, which names the defect.",
    "severity": "high",
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "pnpm"}}],
    "credits": [{"login": "reporter"}],
}

PUBLISHED = {**EMBARGOED, "state": "published"}

SECRETS = ("summary", "description", "vulnerabilities", "credits", "severity")
"""Fields that name the defect, the package or the reporter."""


class Published(unittest.TestCase):
    def test_reads_the_state_github_reports(self) -> None:
        self.assertTrue(is_published(PUBLISHED))

    def test_every_other_state_is_not_published(self) -> None:
        for state in ("triage", "draft", "closed"):
            with self.subTest(state=state):
                self.assertFalse(is_published({**EMBARGOED, "state": state}))

    def test_a_record_with_no_state_is_not_treated_as_published(self) -> None:
        self.assertFalse(is_published({}))


class PublicControlRepository(unittest.TestCase):
    def test_an_embargoed_advisory_keeps_only_the_open_fields(self) -> None:
        reported = project(EMBARGOED, control_is_private=False)
        self.assertEqual(set(reported), set(OPEN_FIELDS) | {REDACTED_NOTE})

    def test_no_field_naming_the_defect_or_the_reporter_survives(self) -> None:
        reported = project(EMBARGOED, control_is_private=False)
        for name in SECRETS:
            with self.subTest(field=name):
                self.assertNotIn(name, reported)

    def test_the_cut_says_it_was_cut_so_a_caller_does_not_read_it_as_the_record(self) -> None:
        self.assertTrue(was_redacted(project(EMBARGOED, control_is_private=False)))

    def test_a_published_advisory_passes_whole_because_it_is_already_public(self) -> None:
        reported = project(PUBLISHED, control_is_private=False)
        self.assertEqual(reported, PUBLISHED)
        self.assertFalse(was_redacted(reported))

    def test_an_open_field_that_is_absent_is_not_invented(self) -> None:
        reported = project({"ghsa_id": "GHSA-abcd-abcd-abcd", "state": "draft"}, control_is_private=False)
        self.assertEqual(set(reported), {"ghsa_id", "state", REDACTED_NOTE})


class PrivateControlRepository(unittest.TestCase):
    def test_an_embargoed_advisory_passes_whole(self) -> None:
        reported = project(EMBARGOED, control_is_private=True)
        self.assertEqual(reported, EMBARGOED)
        self.assertFalse(was_redacted(reported))

    def test_a_published_advisory_passes_whole(self) -> None:
        self.assertEqual(project(PUBLISHED, control_is_private=True), PUBLISHED)
