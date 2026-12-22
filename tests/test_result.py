"""Handing a capability's result back, which was a shell script until it was not.

Every property here was once a line of shell inside
`.github/actions/capability/action.yaml`, checked by nothing.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lib.result import BACKTICK, MINIMUM_FENCE, SENTINEL, Destination, document, report, text

PAYLOAD: dict[str, object] = {"ghsa_id": "GHSA-abcd-abcd-abcd", "state": "triage"}


def captured(payload: dict[str, object], destination: Destination) -> str:
    written = io.StringIO()
    with contextlib.redirect_stdout(written):
        report(payload, destination)
    return written.getvalue()


class Text(unittest.TestCase):
    def test_ends_with_the_sentinel_on_a_line_of_its_own(self) -> None:
        self.assertEqual(text(PAYLOAD).split("\n")[-2], SENTINEL)

    def test_what_precedes_the_sentinel_is_the_payload(self) -> None:
        body = text(PAYLOAD)
        self.assertEqual(json.loads(body.removesuffix(f"{SENTINEL}\n")), PAYLOAD)

    def test_the_keys_are_sorted_so_two_runs_of_one_request_read_alike(self) -> None:
        self.assertEqual(text({"b": 1, "a": 2}), text({"a": 2, "b": 1}))


class Document(unittest.TestCase):
    def test_it_parses_on_its_own(self) -> None:
        self.assertEqual(json.loads(document(PAYLOAD)), PAYLOAD)

    def test_it_carries_no_sentinel(self) -> None:
        self.assertNotIn(SENTINEL, document(PAYLOAD))

    def test_the_streamed_form_is_this_plus_the_sentinel(self) -> None:
        self.assertEqual(text(PAYLOAD), f"{document(PAYLOAD)}{SENTINEL}\n")


class Stdout(unittest.TestCase):
    def test_the_result_sits_between_a_matched_pair_of_markers(self) -> None:
        printed = captured(PAYLOAD, Destination(result_file=None, summary_file=None))
        lines = printed.rstrip("\n").split("\n")
        nonce = lines[0].removeprefix("::stop-commands::")
        self.assertNotEqual(nonce, lines[0])
        self.assertEqual(lines[-1], f"::{nonce}::")

    def test_the_marker_differs_between_runs_so_a_result_cannot_close_it(self) -> None:
        empty = Destination(result_file=None, summary_file=None)
        self.assertNotEqual(
            captured(PAYLOAD, empty).split("\n")[0],
            captured(PAYLOAD, empty).split("\n")[0],
        )

    def test_a_result_holding_a_workflow_command_stays_inside_the_markers(self) -> None:
        printed = captured({"summary": "::add-mask::something"}, Destination(None, None))
        lines = printed.rstrip("\n").split("\n")
        nonce = lines[0].removeprefix("::stop-commands::")
        self.assertEqual(lines[-1], f"::{nonce}::")
        self.assertIn("add-mask", printed)


class Files(unittest.TestCase):
    def test_the_result_file_parses_as_json_with_nothing_stripped_from_it(self) -> None:
        """`tools/decrypt.py` could not open an artifact with a sentinel past the brace."""
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "result.json"
            captured(PAYLOAD, Destination(result_file=result, summary_file=None))
            self.assertEqual(json.loads(result.read_text(encoding="utf-8")), PAYLOAD)
            self.assertNotIn(SENTINEL, result.read_text(encoding="utf-8"))

    def test_the_result_file_holds_the_body_and_nothing_around_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "result.json"
            captured(PAYLOAD, Destination(result_file=result, summary_file=None))
            self.assertEqual(result.read_text(encoding="utf-8"), document(PAYLOAD))

    def test_the_summary_is_appended_rather_than_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            summary.write_text("an earlier step wrote this\n", encoding="utf-8")
            captured(PAYLOAD, Destination(result_file=None, summary_file=summary))
            self.assertTrue(summary.read_text(encoding="utf-8").startswith("an earlier step"))

    def test_the_summary_fence_outruns_the_backticks_inside_the_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            captured({"summary": "a fence ``` inside a description"}, Destination(None, summary))
            opening = summary.read_text(encoding="utf-8").split("\n")[0]
            self.assertEqual(opening, "````json")

    def test_the_summary_fence_holds_json_a_reader_can_copy_out(self) -> None:
        """A block marked `json` that carries the sentinel inside it is not JSON."""
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            captured(PAYLOAD, Destination(result_file=None, summary_file=summary))
            lines = summary.read_text(encoding="utf-8").rstrip("\n").split("\n")
            self.assertEqual(lines[-1], SENTINEL)
            self.assertEqual(json.loads("\n".join(lines[1:-2])), PAYLOAD)

    def test_the_summary_sentinel_follows_the_closing_fence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            captured(PAYLOAD, Destination(result_file=None, summary_file=summary))
            lines = summary.read_text(encoding="utf-8").rstrip("\n").split("\n")
            self.assertTrue(lines[-2].startswith(BACKTICK * MINIMUM_FENCE))

    def test_a_destination_of_nothing_writes_only_to_stdout(self) -> None:
        self.assertIn(SENTINEL, captured(PAYLOAD, Destination(result_file=None, summary_file=None)))


class FromEnvironment(unittest.TestCase):
    def test_an_unset_variable_is_a_reader_that_is_not_there(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=True):
            destination = Destination.from_environment()
        self.assertIsNone(destination.result_file)
        self.assertIsNone(destination.summary_file)

    def test_the_paths_the_runner_set_are_read(self) -> None:
        with mock.patch.dict("os.environ", {"RC_RESULT": "/srv/result.json", "GITHUB_STEP_SUMMARY": "/srv/summary.md"}):
            destination = Destination.from_environment()
        self.assertEqual(destination.result_file, Path("/srv/result.json"))
        self.assertEqual(destination.summary_file, Path("/srv/summary.md"))
