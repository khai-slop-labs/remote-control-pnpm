"""What `tools/keygen.py` writes, and the two destinations it refuses."""

from __future__ import annotations

import io
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import keygen
from lib import keypair, recipient


def run(argv: list[str]) -> tuple[int, str, str]:
    """`keygen.main` with its two streams captured, so a key is not printed here."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = keygen.main(argv)
    return code, out.getvalue(), err.getvalue()


class WhatItWrites(unittest.TestCase):
    def test_the_private_key_goes_to_the_file_and_the_public_key_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "key"
            pair = keypair.generate()
            keygen.write_private_key(destination, pair.private_key)
            stored = destination.read_text(encoding="utf-8")
            self.assertEqual(stored.strip(), pair.private_key)
            self.assertNotIn(pair.public_key, stored)

    def test_the_file_is_readable_by_its_owner_and_nobody_else(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "key"
            keygen.write_private_key(destination, keypair.generate().private_key)
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), keygen.OWNER_ONLY)

    def test_the_directory_it_names_is_created(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "nested" / "deeper" / "key"
            keygen.write_private_key(destination, keypair.generate().private_key)
            self.assertTrue(destination.exists())

    def test_what_it_writes_parses_back_as_the_pair_it_generated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "key"
            self.assertEqual(run(["--out", str(destination)])[0], 0)
            stored = destination.read_text(encoding="utf-8")
            self.assertIsNotNone(keypair.parse_private(stored))


class WhatItRefuses(unittest.TestCase):
    def test_a_destination_inside_this_public_repository(self) -> None:
        """A private key committed here would be a private key published."""
        inside = Path(__file__).resolve().parent / "a-key-that-must-not-be-written"
        self.assertEqual(run(["--out", str(inside)])[0], keygen.REFUSED)
        self.assertFalse(inside.exists())

    def test_a_destination_that_already_holds_a_key(self) -> None:
        """Overwriting one makes every result sealed to it unreadable, silently."""
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "key"
            self.assertEqual(run(["--out", str(destination)])[0], 0)
            first = destination.read_text(encoding="utf-8")
            self.assertEqual(run(["--out", str(destination)])[0], keygen.REFUSED)
            self.assertEqual(destination.read_text(encoding="utf-8"), first)


class WhatItPrints(unittest.TestCase):
    def test_the_public_key_goes_to_the_reader_and_the_private_key_nowhere(self) -> None:
        """The public key is pasted into a dispatch, so it is the one thing printed.

        Printing the private key would copy it into whatever is reading, which
        for an agent is its own transcript.
        """
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "key"
            code, out, err = run(["--out", str(destination)])
            self.assertEqual(code, 0)
            self.assertIsNotNone(recipient.parse(out.strip()))
            stored = destination.read_text(encoding="utf-8").strip()
            self.assertNotIn(stored, out + err)
