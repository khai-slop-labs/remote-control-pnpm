"""The parser primitives every hand-written scanner here is built from."""

from __future__ import annotations

import unittest

from lib.take import take_exactly, take_literal, take_run, take_until, take_while

DIGITS = frozenset("0123456789")
LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")


class TakeWhile(unittest.TestCase):
    def test_takes_the_longest_run_and_leaves_the_rest(self) -> None:
        self.assertEqual(take_while("123abc", DIGITS), ("123", "abc"))

    def test_takes_the_whole_string(self) -> None:
        self.assertEqual(take_while("123", DIGITS), ("123", ""))

    def test_declines_rather_than_taking_nothing(self) -> None:
        self.assertIsNone(take_while("abc", DIGITS))
        self.assertIsNone(take_while("", DIGITS))


class TakeLiteral(unittest.TestCase):
    def test_takes_the_prefix(self) -> None:
        self.assertEqual(take_literal("host: x86_64", "host: "), ("host: ", "x86_64"))

    def test_declines_a_string_that_starts_otherwise(self) -> None:
        self.assertIsNone(take_literal("target: x86_64", "host: "))

    def test_an_exhausted_string_leaves_an_empty_remainder(self) -> None:
        self.assertEqual(take_literal("abc", "abc"), ("abc", ""))


class TakeUntil(unittest.TestCase):
    def test_leaves_the_marker_in_the_remainder(self) -> None:
        self.assertEqual(take_until("name: value", ":"), ("name", ": value"))

    def test_a_marker_at_the_start_takes_nothing_and_still_succeeds(self) -> None:
        self.assertEqual(take_until(":value", ":"), ("", ":value"))

    def test_declines_when_the_marker_is_absent(self) -> None:
        self.assertIsNone(take_until("name value", ":"))


class TakeExactly(unittest.TestCase):
    def test_takes_exactly_the_count_asked_for(self) -> None:
        self.assertEqual(take_exactly("48j6-xg78", 4, LOWER | DIGITS), ("48j6", "-xg78"))

    def test_declines_a_string_too_short_to_fill_the_count(self) -> None:
        self.assertIsNone(take_exactly("48j", 4, LOWER | DIGITS))

    def test_declines_when_a_character_inside_the_count_is_not_allowed(self) -> None:
        self.assertIsNone(take_exactly("48J6", 4, LOWER | DIGITS))

    def test_a_count_of_zero_takes_nothing_and_leaves_everything(self) -> None:
        self.assertEqual(take_exactly("abc", 0, LOWER), ("", "abc"))


class TakeRun(unittest.TestCase):
    def test_takes_the_repetitions_and_stops_at_anything_else(self) -> None:
        self.assertEqual(take_run("```code", "`"), ("```", "code"))

    def test_declines_rather_than_taking_nothing(self) -> None:
        self.assertIsNone(take_run("code", "`"))
