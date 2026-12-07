"""Which commits a push would send, read from what git writes on standard input."""

from __future__ import annotations

import unittest

from lib.pushed_commits import is_absent, updates

ZEROES = "0" * 40
LOCAL = "1" * 40
REMOTE = "2" * 40
LINE = f"refs/heads/master {LOCAL} refs/heads/master {REMOTE}"


class Updates(unittest.TestCase):
    def test_reads_the_two_object_names_out_of_an_update(self) -> None:
        self.assertEqual(list(updates([LINE])), [(LOCAL, REMOTE)])

    def test_reads_every_ref_a_push_of_several_sends(self) -> None:
        other = f"refs/heads/topic {LOCAL} refs/heads/topic {ZEROES}"
        self.assertEqual(len(list(updates([LINE, other]))), 2)

    def test_a_line_git_did_not_write_is_left_alone_rather_than_guessed_at(self) -> None:
        self.assertEqual(list(updates(["", "refs/heads/master", f"refs/heads/master {LOCAL}"])), [])


class Absent(unittest.TestCase):
    def test_the_all_zero_object_is_a_ref_that_does_not_exist(self) -> None:
        self.assertTrue(is_absent(ZEROES))

    def test_an_empty_field_reads_as_absent(self) -> None:
        self.assertTrue(is_absent(""))

    def test_a_real_object_name_is_present(self) -> None:
        self.assertFalse(is_absent(LOCAL))

    def test_an_object_name_that_merely_holds_zeroes_is_present(self) -> None:
        self.assertFalse(is_absent("0" * 39 + "a"))
