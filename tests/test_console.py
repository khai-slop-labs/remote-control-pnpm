"""Narration is held to text, because a runner reads a log's every line."""

from __future__ import annotations

import io
import sys
import unittest
from unittest import mock

from lib.console import say


def narrated(message: str) -> str:
    written = io.StringIO()
    with mock.patch.object(sys, "stderr", written):
        say(message)
    return written.getvalue()


class Say(unittest.TestCase):
    def test_an_ordinary_message_is_written_as_it_stands(self) -> None:
        self.assertEqual(narrated("REFUSED: it is not there"), "REFUSED: it is not there\n")

    def test_a_line_a_runner_would_read_as_a_command_is_indented_away(self) -> None:
        self.assertEqual(narrated("::add-mask::something"), "  ::add-mask::something\n")

    def test_a_command_on_a_later_line_is_indented_too(self) -> None:
        """GitHub says what went wrong, and its message can quote a dispatch's payload."""
        self.assertEqual(
            narrated("REFUSED: GitHub declined it:\n::set-output name=x::y"),
            "REFUSED: GitHub declined it:\n  ::set-output name=x::y\n",
        )

    def test_a_marker_inside_a_line_is_left_alone(self) -> None:
        self.assertEqual(narrated("the path a::b holds it"), "the path a::b holds it\n")

    def test_an_empty_message_is_a_blank_line(self) -> None:
        self.assertEqual(narrated(""), "\n")
