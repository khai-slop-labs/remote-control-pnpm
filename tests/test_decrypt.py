"""Opening a result, which is the other end of what a capability sealed."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import decrypt
from lib import keypair, recipient, sealed
from lib.errors import Refused
from lib.redaction import SEALED_NOTE, project

EMBARGOED: dict[str, object] = {
    "ghsa_id": "GHSA-abcd-abcd-abcd",
    "state": "triage",
    "html_url": "https://github.com/pnpm/pnpm/security/advisories/GHSA-abcd-abcd-abcd",
    "summary": "a defect under embargo",
    "severity": "high",
}
ANOTHER = {**EMBARGOED, "ghsa_id": "GHSA-wxyz-wxyz-wxyz", "summary": "a second defect"}


def run(argv: list[str]) -> int:
    """`decrypt.main` with its two streams captured, so no advisory is printed here."""
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return decrypt.main(argv)


def sealed_result(public_key: str, advisories: list[dict[str, object]]) -> dict[str, object]:
    """A listing as a run would write it, with each advisory sealed."""
    key = recipient.parse(public_key)
    return {
        "repository": "pnpm/pnpm",
        "count": len(advisories),
        "advisories": [project(one, control_is_private=False, recipient=key) for one in advisories],
    }


class ARunsResult(unittest.TestCase):
    def setUp(self) -> None:
        self.pair = keypair.generate()
        self.private_key = keypair.parse_private(self.pair.private_key)

    def test_one_advisory_opens_to_the_whole_record(self) -> None:
        document = sealed_result(self.pair.public_key, [EMBARGOED])
        opened = decrypt.opened(document, self.private_key)
        assert isinstance(opened, dict)
        self.assertEqual(opened["advisories"], [EMBARGOED])

    def test_every_advisory_in_a_listing_opens(self) -> None:
        """A listing seals each element, so the walk has to reach every one."""
        document = sealed_result(self.pair.public_key, [EMBARGOED, ANOTHER])
        opened = decrypt.opened(document, self.private_key)
        assert isinstance(opened, dict)
        self.assertEqual(opened["advisories"], [EMBARGOED, ANOTHER])

    def test_the_fields_that_were_never_sealed_are_left_as_they_are(self) -> None:
        document = sealed_result(self.pair.public_key, [EMBARGOED])
        opened = decrypt.opened(document, self.private_key)
        assert isinstance(opened, dict)
        self.assertEqual(opened["repository"], "pnpm/pnpm")
        self.assertEqual(opened["count"], 1)

    def test_a_result_that_was_never_sealed_passes_through(self) -> None:
        """A published advisory's result holds no sealed field and opens to itself."""
        document = {"advisories": [{"ghsa_id": "GHSA-abcd-abcd-abcd", "state": "published"}]}
        self.assertEqual(decrypt.opened(document, self.private_key), document)

    def test_the_wrong_key_is_refused_rather_than_opened_to_nonsense(self) -> None:
        document = sealed_result(self.pair.public_key, [EMBARGOED])
        other = keypair.parse_private(keypair.generate().private_key)
        with self.assertRaisesRegex(Refused, "would not open"):
            decrypt.opened(document, other)

    def test_a_ciphertext_moved_between_advisories_is_refused(self) -> None:
        """The identifier beside the ciphertext is not what the ciphertext is bound to.

        So relabelling one advisory's sealed fields with another's identifier
        fails rather than presenting them as that advisory's text.
        """
        document = sealed_result(self.pair.public_key, [EMBARGOED])
        record = document["advisories"][0]  # type: ignore[index]
        assert isinstance(record, dict)
        envelope = record[SEALED_NOTE]
        assert isinstance(envelope, dict)
        envelope["ghsa_id"] = "GHSA-wxyz-wxyz-wxyz"
        with self.assertRaisesRegex(Refused, "would not open"):
            decrypt.opened(document, self.private_key)

    def test_a_result_sealed_with_another_scheme_is_refused_by_name(self) -> None:
        document = sealed_result(self.pair.public_key, [EMBARGOED])
        record = document["advisories"][0]  # type: ignore[index]
        assert isinstance(record, dict)
        envelope = record[SEALED_NOTE]
        assert isinstance(envelope, dict)
        envelope["scheme"] = "something-else"
        with self.assertRaisesRegex(Refused, sealed.SCHEME):
            decrypt.opened(document, self.private_key)

    def test_a_sealed_field_missing_its_ciphertext_is_refused(self) -> None:
        document = {"advisories": [{SEALED_NOTE: {"scheme": sealed.SCHEME}}]}
        with self.assertRaisesRegex(Refused, "ghsa_id and ciphertext"):
            decrypt.opened(document, self.private_key)


class TheCommand(unittest.TestCase):
    def test_it_opens_a_file_a_run_wrote(self) -> None:
        pair = keypair.generate()
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "key"
            key_file.write_text(pair.private_key + "\n", encoding="utf-8")
            result_file = Path(directory) / "result.json"
            document = sealed_result(pair.public_key, [EMBARGOED])
            result_file.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(run([str(result_file), "--key", str(key_file)]), 0)

    def test_a_missing_file_is_reported_rather_than_raised(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "key"
            key_file.write_text(keypair.generate().private_key, encoding="utf-8")
            absent = Path(directory) / "nothing.json"
            self.assertEqual(run([str(absent), "--key", str(key_file)]), decrypt.FAULT)

    def test_the_wrong_key_exits_one_rather_than_zero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "key"
            key_file.write_text(keypair.generate().private_key, encoding="utf-8")
            result_file = Path(directory) / "result.json"
            document = sealed_result(keypair.generate().public_key, [EMBARGOED])
            result_file.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(run([str(result_file), "--key", str(key_file)]), decrypt.REFUSED)
