"""The advisory identifier is parsed because it is pasted into a request path."""

from __future__ import annotations

import unittest

from lib.errors import Refused
from lib.ghsa import parse

REAL = "GHSA-xwqh-w7q3-hm98"


class Parse(unittest.TestCase):
    def test_accepts_an_identifier_github_issued(self) -> None:
        self.assertEqual(parse(REAL), REAL)

    def test_accepts_groups_of_letters_and_groups_of_digits(self) -> None:
        self.assertEqual(parse("GHSA-abcd-1234-wxyz"), "GHSA-abcd-1234-wxyz")

    def test_refuses_a_group_of_the_wrong_length(self) -> None:
        for identifier in ("GHSA-xwq-w7q3-hm98", "GHSA-xwqhh-w7q3-hm98"):
            with self.subTest(identifier=identifier), self.assertRaises(Refused):
                parse(identifier)

    def test_refuses_a_missing_or_extra_group(self) -> None:
        for identifier in ("GHSA-xwqh-w7q3", "GHSA-xwqh-w7q3-hm98-abcd"):
            with self.subTest(identifier=identifier), self.assertRaises(Refused):
                parse(identifier)

    def test_refuses_the_prefix_in_another_case(self) -> None:
        with self.assertRaises(Refused):
            parse("ghsa-xwqh-w7q3-hm98")

    def test_refuses_uppercase_inside_a_group(self) -> None:
        with self.assertRaises(Refused):
            parse("GHSA-XWQH-w7q3-hm98")

    def test_refuses_a_path_that_would_leave_the_advisory_endpoint(self) -> None:
        for identifier in ("GHSA-xwqh-w7q3-hm98/cve", "../../repos/other/repo", "GHSA-xwqh-w7q3-hm98?x=1"):
            with self.subTest(identifier=identifier), self.assertRaises(Refused):
                parse(identifier)

    def test_refuses_the_empty_string(self) -> None:
        with self.assertRaises(Refused):
            parse("")

    def test_names_the_shape_it_wanted(self) -> None:
        with self.assertRaises(Refused) as caught:
            parse("nonsense")
        self.assertIn("GHSA-xxxx-xxxx-xxxx", str(caught.exception))
