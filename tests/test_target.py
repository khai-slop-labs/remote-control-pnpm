"""The repository is pinned so a dispatch cannot aim the owner's token elsewhere."""

from __future__ import annotations

import unittest

from lib.errors import Refused
from lib.target import ALLOWED, DEFAULT, parse


class Parse(unittest.TestCase):
    def test_no_repository_named_is_the_default(self) -> None:
        self.assertEqual(parse(None), DEFAULT)

    def test_the_default_is_one_this_remote_control_serves(self) -> None:
        self.assertIn(DEFAULT, ALLOWED)

    def test_a_served_repository_passes(self) -> None:
        for repository in ALLOWED:
            with self.subTest(repository=repository):
                self.assertEqual(parse(repository), repository)

    def test_any_other_repository_is_refused_and_the_list_is_named(self) -> None:
        with self.assertRaises(Refused) as caught:
            parse("attacker/repo")
        self.assertIn(DEFAULT, str(caught.exception))

    def test_a_near_miss_of_a_served_repository_is_refused(self) -> None:
        for repository in ("pnpm/pnpm.io", "PNPM/PNPM", " pnpm/pnpm", "pnpm/pnpm/"):
            with self.subTest(repository=repository), self.assertRaises(Refused):
                parse(repository)
