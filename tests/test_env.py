"""Reading what the workflow set, and refusing a value of the wrong shape."""

from __future__ import annotations

import unittest
from unittest import mock

from lib import env
from lib.errors import Fault, Refused

NAME = "RC_TEST_VALUE"


class Required(unittest.TestCase):
    def test_hands_back_what_was_set(self) -> None:
        with mock.patch.dict("os.environ", {NAME: "value"}):
            self.assertEqual(env.required(NAME), "value")

    def test_an_absent_variable_is_the_workflow_s_fault(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=True), self.assertRaises(Fault):
            env.required(NAME)

    def test_an_empty_variable_reads_as_absent(self) -> None:
        with mock.patch.dict("os.environ", {NAME: ""}), self.assertRaises(Fault):
            env.required(NAME)


class Optional(unittest.TestCase):
    def test_an_empty_input_is_nothing_rather_than_the_empty_string(self) -> None:
        with mock.patch.dict("os.environ", {NAME: ""}):
            self.assertIsNone(env.optional(NAME))

    def test_an_absent_input_is_nothing(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(env.optional(NAME))


class Flag(unittest.TestCase):
    def test_reads_the_two_spellings_github_writes(self) -> None:
        for text, expected in (("true", True), ("false", False)):
            with self.subTest(text=text), mock.patch.dict("os.environ", {NAME: text}):
                self.assertIs(env.flag(NAME), expected)

    def test_refuses_any_other_spelling_rather_than_reading_it_as_false(self) -> None:
        for text in ("True", "FALSE", "1", "0", "yes", "no"):
            with self.subTest(text=text), mock.patch.dict("os.environ", {NAME: text}), self.assertRaises(Fault):
                env.flag(NAME)

    def test_a_context_value_that_vanished_arrives_empty_and_is_not_false(self) -> None:
        with mock.patch.dict("os.environ", {NAME: ""}), self.assertRaises(Fault):
            env.flag(NAME)


class OneOf(unittest.TestCase):
    def test_accepts_a_listed_value(self) -> None:
        with mock.patch.dict("os.environ", {NAME: "draft"}):
            self.assertEqual(env.one_of(NAME, frozenset({"draft", "published"})), "draft")

    def test_refuses_an_unlisted_value_and_names_the_list(self) -> None:
        with mock.patch.dict("os.environ", {NAME: "sideways"}), self.assertRaises(Refused) as caught:
            env.one_of(NAME, frozenset({"draft", "published"}))
        self.assertIn("draft, published", str(caught.exception))
