"""Running git, and the difference between reading its output and its status."""

from __future__ import annotations

import unittest

from gitrepo import repository
from lib.gitcmd import GitError, git_output, git_succeeds


class Output(unittest.TestCase):
    def test_hands_back_what_git_wrote(self) -> None:
        with repository() as repo:
            self.assertEqual(git_output(["rev-parse", "--is-inside-work-tree"], cwd=repo).strip(), "true")

    def test_a_non_zero_exit_is_an_error_naming_the_command(self) -> None:
        with repository() as repo:
            with self.assertRaises(GitError) as caught:
                git_output(["cat-file", "-e", "deadbeef"], cwd=repo)
            self.assertIn("cat-file", str(caught.exception))


class Succeeds(unittest.TestCase):
    """A question git answers by its status, which `git_output` would raise on."""

    def test_a_command_that_worked_is_true(self) -> None:
        with repository() as repo:
            self.assertIs(git_succeeds(["rev-parse", "--git-dir"], cwd=repo), True)

    def test_a_command_that_failed_is_false_rather_than_an_error(self) -> None:
        with repository() as repo:
            self.assertIs(git_succeeds(["cat-file", "-e", "deadbeef"], cwd=repo), False)
