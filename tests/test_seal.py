"""Sealing a dispatch input, and the mistakes that must not reach a dispatch."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

import seal
from lib import keypair, keyprefix, sealed

GHSA = "GHSA-abcd-abcd-abcd"
MARKER = "EMBARGOED-MARKER-DO-NOT-PUBLISH"


def run(arguments: list[str], text: bytes = MARKER.encode()) -> tuple[int, str, str]:
    """The command's status and both channels, with `text` as the input file."""
    out, err = io.StringIO(), io.StringIO()
    with TemporaryDirectory() as where:
        source = Path(where) / "body.txt"
        source.write_bytes(text)
        with redirect_stdout(out), redirect_stderr(err):
            status = seal.main([*arguments, "--in", str(source)])
    return status, out.getvalue(), err.getvalue()


def key_file(where: str, text: str) -> str:
    path = Path(where) / "key.txt"
    path.write_text(text + "\n", encoding="utf-8")
    return str(path)


class WhatItWrites(unittest.TestCase):
    def test_a_sealed_input_the_control_can_open(self) -> None:
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            status, printed, _ = run(
                ["--capability", "comment-create", "--ghsa", GHSA, "--key", key_file(where, pair.public_key)]
            )
        self.assertEqual(status, 0)
        self.assertTrue(sealed.is_sealed(printed.strip()))
        opened = sealed.open_request(printed.strip(), keypair.parse_private(pair.private_key), "comment-create", GHSA)
        self.assertEqual(opened, MARKER.encode())

    def test_neither_channel_carries_the_text_it_sealed(self) -> None:
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            _, printed, said = run(
                ["--capability", "comment-create", "--ghsa", GHSA, "--key", key_file(where, pair.public_key)]
            )
        self.assertNotIn(MARKER, printed)
        self.assertNotIn(MARKER, said)

    def test_a_draft_seals_without_an_advisory_that_does_not_exist_yet(self) -> None:
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            status, printed, _ = run(["--capability", "draft-create", "--key", key_file(where, pair.public_key)])
        self.assertEqual(status, 0)
        opened = sealed.open_request(printed.strip(), keypair.parse_private(pair.private_key), "draft-create", None)
        self.assertEqual(opened, MARKER.encode())


class WhatItRefuses(unittest.TestCase):
    def test_the_private_half_pasted_in_place_of_the_public_one(self) -> None:
        """The two halves are one command apart, and only one of them may be copied."""
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            status, printed, said = run(
                ["--capability", "comment-create", "--ghsa", GHSA, "--key", key_file(where, pair.private_key)]
            )
        self.assertEqual(status, seal.REFUSED)
        self.assertIn("private half", said)
        self.assertEqual(printed, "")

    def test_a_capability_that_takes_no_sealed_input(self) -> None:
        pair = keypair.generate()
        for command in ("publish", "close", "fork-create", "list"):
            with self.subTest(capability=command), TemporaryDirectory() as where:
                status, _, said = run(
                    ["--capability", command, "--ghsa", GHSA, "--key", key_file(where, pair.public_key)]
                )
                self.assertEqual(status, seal.REFUSED)
                self.assertIn("takes no sealed input", said)

    def test_a_capability_that_acts_on_an_advisory_with_none_named(self) -> None:
        pair = keypair.generate()
        for command in sorted(seal.NEEDS_ADVISORY):
            with self.subTest(capability=command), TemporaryDirectory() as where:
                status, _, said = run(["--capability", command, "--key", key_file(where, pair.public_key)])
                self.assertEqual(status, seal.REFUSED)
                self.assertIn("--ghsa", said)

    def test_an_advisory_named_for_the_capability_that_creates_one(self) -> None:
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            status, _, said = run(
                ["--capability", "draft-create", "--ghsa", GHSA, "--key", key_file(where, pair.public_key)]
            )
        self.assertEqual(status, seal.REFUSED)
        self.assertIn("no identifier to bind to", said)

    def test_an_identifier_that_is_not_one(self) -> None:
        pair = keypair.generate()
        with TemporaryDirectory() as where:
            status, _, said = run(
                ["--capability", "comment-create", "--ghsa", "not-one", "--key", key_file(where, pair.public_key)]
            )
        self.assertEqual(status, seal.REFUSED)
        self.assertIn("advisory identifier", said)

    def test_text_that_is_empty(self) -> None:
        pair = keypair.generate()
        for empty in (b"", b"   \n"):
            with self.subTest(text=repr(empty)), TemporaryDirectory() as where:
                status, _, said = run(
                    ["--capability", "comment-create", "--ghsa", GHSA, "--key", key_file(where, pair.public_key)],
                    text=empty,
                )
                self.assertEqual(status, seal.REFUSED)
                self.assertIn("nothing to seal", said)

    def test_a_key_file_that_is_not_there(self) -> None:
        status, _, said = run(["--capability", "comment-create", "--ghsa", GHSA, "--key", "/nowhere/key.txt"])
        self.assertEqual(status, seal.REFUSED)
        self.assertIn("key.txt", said)

    def test_a_key_that_is_neither_half(self) -> None:
        with TemporaryDirectory() as where:
            status, _, said = run(
                ["--capability", "comment-create", "--ghsa", GHSA, "--key", key_file(where, "nonsense")]
            )
        self.assertEqual(status, seal.REFUSED)
        self.assertIn(keyprefix.PUBLIC, said)
