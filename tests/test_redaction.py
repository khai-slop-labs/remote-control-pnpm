"""What an advisory may say in a log that is not private.

The two facts that let a record through are the control repository being
private and the advisory being published. Neither is a dispatch input, so the
cases below are the whole decision.
"""

from __future__ import annotations

import json
import unittest

from lib import keypair, recipient, sealed
from lib.errors import Fault
from lib.redaction import (
    OPEN_FIELDS,
    REDACTED_NOTE,
    SEALED_NOTE,
    is_published,
    project,
    was_redacted,
    was_sealed,
)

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
        reported = project({"state": "draft"}, control_is_private=False)
        self.assertEqual(set(reported), {REDACTED_NOTE})

    def test_only_the_identifier_travels_in_clear(self) -> None:
        """Widening this is the disclosure the seal exists to prevent, so it fails here.

        A log that carries an advisory's state tells a reader which reports were
        closed without ever being published, which GitHub discloses nowhere else.
        """
        self.assertEqual(OPEN_FIELDS, ("ghsa_id",))

    def test_the_state_is_sealed_with_the_rest(self) -> None:
        reported = project(EMBARGOED, control_is_private=False)
        self.assertNotIn("state", reported)
        for name in ("created_at", "updated_at", "html_url"):
            with self.subTest(field=name):
                self.assertNotIn(name, reported)


class PrivateControlRepository(unittest.TestCase):
    def test_an_embargoed_advisory_passes_whole(self) -> None:
        reported = project(EMBARGOED, control_is_private=True)
        self.assertEqual(reported, EMBARGOED)
        self.assertFalse(was_redacted(reported))

    def test_a_published_advisory_passes_whole(self) -> None:
        self.assertEqual(project(PUBLISHED, control_is_private=True), PUBLISHED)


class SealedToARecipient(unittest.TestCase):
    """What a dispatch that named a key gets back, and what the log holds instead.

    The key only decides whether the embargoed fields travel encrypted or not at
    all. It cannot widen what travels in clear, which stays `OPEN_FIELDS` in
    every case, so a dispatch cannot ask for a disclosure by naming a key.
    """

    def setUp(self) -> None:
        self.pair = keypair.generate()
        self.recipient = recipient.parse(self.pair.public_key)
        self.reported = project(EMBARGOED, control_is_private=False, recipient=self.recipient)

    def test_the_open_fields_stay_in_clear_so_a_run_can_be_read(self) -> None:
        for name in OPEN_FIELDS:
            with self.subTest(field=name):
                self.assertEqual(self.reported[name], EMBARGOED[name])

    def test_nothing_else_is_in_clear(self) -> None:
        self.assertEqual(set(self.reported), set(OPEN_FIELDS) | {SEALED_NOTE})

    def test_no_embargoed_value_appears_anywhere_in_the_record(self) -> None:
        """Serialised whole, because a value nested in a list leaks as readily."""
        written = json.dumps(self.reported)
        for name in SECRETS:
            with self.subTest(field=name):
                self.assertNotIn(json.dumps(EMBARGOED[name])[1:-1], written)

    def test_the_sealed_field_names_what_it_holds_and_what_sealed_it(self) -> None:
        """The names and the scheme are the same for every advisory GitHub serves.

        They disclose nothing and a run whose result will not open is far harder
        to diagnose without them.
        """
        envelope = self.reported[SEALED_NOTE]
        assert isinstance(envelope, dict)
        self.assertEqual(envelope["scheme"], sealed.SCHEME)
        self.assertEqual(envelope["ghsa_id"], EMBARGOED["ghsa_id"])
        self.assertEqual(envelope["fields"], sorted(set(EMBARGOED) - set(OPEN_FIELDS)))

    def test_the_sealed_fields_open_to_exactly_what_was_cut(self) -> None:
        envelope = self.reported[SEALED_NOTE]
        assert isinstance(envelope, dict)
        ciphertext = envelope["ciphertext"]
        assert isinstance(ciphertext, str)
        identifier = EMBARGOED["ghsa_id"]
        assert isinstance(identifier, str)
        opened = json.loads(sealed.unseal(ciphertext, keypair.parse_private(self.pair.private_key), identifier))
        self.assertEqual(opened, {k: v for k, v in EMBARGOED.items() if k not in OPEN_FIELDS})

    def test_it_says_it_was_sealed_rather_than_cut(self) -> None:
        self.assertTrue(was_sealed(self.reported))
        self.assertFalse(was_redacted(self.reported))

    def test_a_published_advisory_is_not_sealed_because_it_is_already_public(self) -> None:
        """Encrypting it would hide what GitHub discloses and make a run opaque."""
        reported = project(PUBLISHED, control_is_private=False, recipient=self.recipient)
        self.assertEqual(reported, PUBLISHED)
        self.assertFalse(was_sealed(reported))

    def test_a_private_control_repository_is_not_sealed_either(self) -> None:
        """The log is already as closed as the advisory, so sealing adds nothing."""
        reported = project(EMBARGOED, control_is_private=True, recipient=self.recipient)
        self.assertEqual(reported, EMBARGOED)
        self.assertFalse(was_sealed(reported))

    def test_a_record_of_open_fields_only_is_not_sealed(self) -> None:
        """There is nothing embargoed to seal, so an empty ciphertext is not written."""
        open_only = {name: EMBARGOED[name] for name in OPEN_FIELDS}
        reported = project(open_only, control_is_private=False, recipient=self.recipient)
        self.assertFalse(was_sealed(reported))
        self.assertTrue(was_redacted(reported))

    def test_an_advisory_with_no_identifier_cannot_be_sealed(self) -> None:
        """A ciphertext is bound to the advisory, so there is nothing to bind it to."""
        with self.assertRaisesRegex(Fault, "ghsa_id"):
            project(
                {"state": "triage", "summary": "a defect"},
                control_is_private=False,
                recipient=self.recipient,
            )


class SealedToNoRecipient(unittest.TestCase):
    def test_the_record_is_cut_as_it_was_before_keys_existed(self) -> None:
        reported = project(EMBARGOED, control_is_private=False, recipient=None)
        self.assertEqual(set(reported), set(OPEN_FIELDS) | {REDACTED_NOTE})

    def test_the_cut_says_a_key_is_the_way_through(self) -> None:
        reported = project(EMBARGOED, control_is_private=False)
        self.assertIn("recipient key", str(reported[REDACTED_NOTE]))
