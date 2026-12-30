"""Publishing the half that encrypts, without ever printing the half that opens."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import control_key
from lib import keypair, keyprefix, recipient


def run(environment: dict[str, str]) -> tuple[int, str, str]:
    """The command's status and both of its channels."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict("os.environ", environment, clear=True):
        with redirect_stdout(out), redirect_stderr(err):
            status = control_key.main([])
    return status, out.getvalue(), err.getvalue()


class ThePublicKeyItPrints(unittest.TestCase):
    def test_is_the_half_a_dispatcher_seals_to(self) -> None:
        pair = keypair.generate()
        status, printed, _ = run({control_key.CONTROL_KEY: pair.private_key})
        self.assertEqual(status, 0)
        self.assertEqual(printed.strip(), pair.public_key)
        self.assertIsNotNone(recipient.parse(printed.strip()))

    def test_goes_to_the_channel_a_caller_reads(self) -> None:
        """Narration is on stderr, so the key alone can be piped into a file."""
        pair = keypair.generate()
        _, printed, said = run({control_key.CONTROL_KEY: pair.private_key})
        self.assertTrue(printed.strip().startswith(keyprefix.PUBLIC))
        self.assertNotIn(keyprefix.PUBLIC, said)


class TheHalfItMustNeverPrint(unittest.TestCase):
    def test_no_channel_carries_the_secret_it_was_given(self) -> None:
        pair = keypair.generate()
        _, printed, said = run({control_key.CONTROL_KEY: pair.private_key})
        body = pair.private_key.removeprefix(keyprefix.PRIVATE)
        for channel, name in ((printed, "stdout"), (said, "stderr")):
            with self.subTest(channel=name):
                self.assertNotIn(pair.private_key, channel)
                self.assertNotIn(body, channel)
                self.assertNotIn(keyprefix.PRIVATE, channel)

    def test_a_malformed_secret_is_refused_without_quoting_it(self) -> None:
        body = "A1b2C3d4E5f6G7h8I9j0" * 3
        status, printed, said = run({control_key.CONTROL_KEY: keyprefix.PRIVATE + body})
        self.assertEqual(status, control_key.REFUSED)
        self.assertNotIn(body, said)
        self.assertEqual(printed, "")

    def test_a_secret_the_workflow_did_not_set_is_a_fault(self) -> None:
        """The dispatcher cannot fix an unset secret, so it is not their refusal."""
        status, printed, said = run({})
        self.assertEqual(status, control_key.FAULT)
        self.assertIn(control_key.CONTROL_KEY, said)
        self.assertEqual(printed, "")


class ItsArguments(unittest.TestCase):
    def test_it_takes_none(self) -> None:
        pair = keypair.generate()
        with mock.patch.dict("os.environ", {control_key.CONTROL_KEY: pair.private_key}, clear=True):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(control_key.main(["--out", "somewhere"]), control_key.FAULT)
