"""Every field read out of an answer is a claim, and these make it once."""

from __future__ import annotations

import unittest

from lib.errors import Fault
from lib.jsonread import as_mapping, as_sequence, as_str, field, optional_string, string_field


class Narrowing(unittest.TestCase):
    def test_an_object_passes_as_a_mapping(self) -> None:
        self.assertEqual(as_mapping({"a": 1}, "an advisory"), {"a": 1})

    def test_an_array_where_an_object_was_expected_names_what_was_read(self) -> None:
        with self.assertRaises(Fault) as caught:
            as_mapping([], "an advisory")
        self.assertIn("an advisory", str(caught.exception))
        self.assertIn("list", str(caught.exception))

    def test_an_array_passes_as_a_sequence(self) -> None:
        self.assertEqual(as_sequence([1, 2], "the advisories"), [1, 2])

    def test_an_object_where_an_array_was_expected_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            as_sequence({}, "the advisories")

    def test_a_string_passes_as_a_string(self) -> None:
        self.assertEqual(as_str("GHSA", "the identifier"), "GHSA")

    def test_null_is_not_a_string(self) -> None:
        with self.assertRaises(Fault):
            as_str(None, "the identifier")


class Fields(unittest.TestCase):
    def test_a_present_field_is_handed_back_whatever_its_type(self) -> None:
        self.assertIsNone(field({"cve_id": None}, "cve_id", "an advisory"))

    def test_an_absent_field_names_the_record_and_the_field(self) -> None:
        with self.assertRaises(Fault) as caught:
            field({}, "ghsa_id", "an advisory")
        self.assertIn("an advisory", str(caught.exception))
        self.assertIn("ghsa_id", str(caught.exception))

    def test_a_string_field_narrows_as_it_reads(self) -> None:
        self.assertEqual(string_field({"state": "draft"}, "state", "an advisory"), "draft")

    def test_a_string_field_of_another_type_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            string_field({"state": 3}, "state", "an advisory")

    def test_an_optional_string_treats_null_and_absent_alike(self) -> None:
        self.assertIsNone(optional_string({"cve_id": None}, "cve_id"))
        self.assertIsNone(optional_string({}, "cve_id"))

    def test_an_optional_string_hands_back_a_string_it_finds(self) -> None:
        self.assertEqual(optional_string({"cve_id": "CVE-2026-1"}, "cve_id"), "CVE-2026-1")
