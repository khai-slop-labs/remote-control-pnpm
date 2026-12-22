"""What the next page's cursor is read as, and what is refused instead of followed."""

from __future__ import annotations

import unittest

from lib.errors import Fault
from lib.link import CURSOR_LIMIT, next_cursor

AFTER = "Y3Vyc29yOnYyOpHOAAdaYQ%3D%3D"
BASE = "https://api.github.com/repositories/1/security-advisories"


def header(url: str, relation: str = "next") -> str:
    return f'<{url}>; rel="{relation}"'


class AnAnswerWithNoNextLink(unittest.TestCase):
    def test_no_header_at_all_is_the_last_page(self) -> None:
        self.assertIsNone(next_cursor(None))

    def test_an_empty_header_is_the_last_page(self) -> None:
        self.assertIsNone(next_cursor(""))

    def test_a_header_naming_only_other_relations_is_the_last_page(self) -> None:
        self.assertIsNone(next_cursor(f"{header(BASE, 'prev')}, {header(BASE, 'first')}"))

    def test_a_header_this_cannot_read_as_a_link_is_the_last_page(self) -> None:
        self.assertIsNone(next_cursor("not a link at all"))


class AnAnswerWithANextLink(unittest.TestCase):
    def test_the_cursor_is_taken_from_it(self) -> None:
        self.assertEqual(next_cursor(header(f"{BASE}?per_page=100&after={AFTER}")), AFTER)

    def test_the_cursor_keeps_its_percent_encoding(self) -> None:
        """It goes back into a query as it arrived, so decoding it would corrupt it."""
        self.assertIn("%3D%3D", next_cursor(header(f"{BASE}?after={AFTER}")) or "")

    def test_it_is_found_after_another_relation(self) -> None:
        both = f"{header(BASE, 'first')}, {header(f'{BASE}?after={AFTER}')}"
        self.assertEqual(next_cursor(both), AFTER)

    def test_it_is_found_before_another_relation(self) -> None:
        both = f"{header(f'{BASE}?after={AFTER}')}, {header(BASE, 'last')}"
        self.assertEqual(next_cursor(both), AFTER)

    def test_the_relation_is_matched_without_regard_to_case(self) -> None:
        self.assertEqual(next_cursor(f'<{BASE}?after={AFTER}>; REL="NEXT"'), AFTER)

    def test_nothing_but_the_cursor_is_taken_from_the_url(self) -> None:
        """The URL is discarded rather than requested, so its host cannot redirect a run."""
        elsewhere = f"https://attacker.example/x?after={AFTER}"
        self.assertEqual(next_cursor(header(elsewhere)), AFTER)


class ANextLinkWithMoreThanACursor(unittest.TestCase):
    def test_a_cursor_followed_by_another_parameter_is_read_alone(self) -> None:
        """`&` separates parameters, so it never reaches the value a cursor is."""
        self.assertEqual(next_cursor(header(f"{BASE}?after={AFTER}&per_page=100")), AFTER)

    def test_a_cursor_preceded_by_another_parameter_is_read_alone(self) -> None:
        self.assertEqual(next_cursor(header(f"{BASE}?per_page=100&after={AFTER}")), AFTER)


class ANextLinkThatCannotBeFollowed(unittest.TestCase):
    """A fault, not a last page: reporting fewer advisories than exist says nothing.

    Treating an unreadable next link as the end of the listing is the failure the
    cursor is followed to fix, so each of these stops the run instead.
    """

    def test_a_next_link_with_no_query_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            next_cursor(header(BASE))

    def test_a_next_link_naming_no_cursor_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            next_cursor(header(f"{BASE}?per_page=100"))

    def test_an_empty_cursor_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            next_cursor(header(f"{BASE}?after="))

    def test_a_cursor_longer_than_one_github_sends_is_a_fault(self) -> None:
        with self.assertRaises(Fault):
            next_cursor(header(f"{BASE}?after={'a' * (CURSOR_LIMIT + 1)}"))

    def test_a_cursor_carrying_a_query_separator_is_a_fault(self) -> None:
        """Taken as given it would add a parameter to the request this builds."""
        for carried in ("a#fragment", "a/b", "a?b", "a b", "a<b"):
            with self.subTest(cursor=carried), self.assertRaises(Fault):
                next_cursor(header(f"{BASE}?after={carried}"))
