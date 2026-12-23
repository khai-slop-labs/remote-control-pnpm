"""Which commits a push would send, read from what git writes on standard input."""

from __future__ import annotations

import unittest

import gitrepo
from gitrepo import UNHELD
from lib.pushed_commits import failures, is_absent, is_held, listed, revisions, updates

PREFIX = "ghp" + "_"
BODY = "A1b2C3d4E5f6G7h8I9j0"
TOKEN = PREFIX + BODY
"""A credential assembled from parts, so this file holds no literal a scan would find."""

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


class WhichArgumentsAListingAsksFor(unittest.TestCase):
    """The one decision `revisions` makes, without git in the way of reading it."""

    def test_a_remote_tip_this_clone_holds_begins_a_range(self) -> None:
        self.assertEqual(listed(LOCAL, REMOTE, from_remote=True), ["rev-list", f"{REMOTE}..{LOCAL}"])

    def test_a_tip_that_cannot_be_named_asks_for_what_no_remote_holds(self) -> None:
        self.assertEqual(
            listed(LOCAL, REMOTE, from_remote=False),
            ["rev-list", "--max-count=200", LOCAL, "--not", "--remotes"],
        )

    def test_neither_shape_names_the_remote_as_a_revision_to_scan(self) -> None:
        """A commit the remote already holds is not this push's to answer for."""
        self.assertNotIn(REMOTE, listed(LOCAL, REMOTE, from_remote=False))


class WhatGitIsAskedAboutARealRepository(unittest.TestCase):
    """The functions that only git can answer, asked of git.

    These were the untested half of this module. A `rev-list` naming an object
    the clone does not hold exits 128, and `pre-push` died of it with a
    traceback: a push after somebody else's push, before a fetch. The push
    should fail, and it did, but git never got to say the remote was ahead.
    """

    def test_a_commit_the_clone_holds_is_held(self) -> None:
        with gitrepo.repository() as repo:
            self.assertIs(is_held(repo, gitrepo.commit(repo, "feat: one")), True)

    def test_an_object_name_the_clone_does_not_hold_is_not_held(self) -> None:
        with gitrepo.repository() as repo:
            gitrepo.commit(repo, "feat: one")
            self.assertIs(is_held(repo, UNHELD), False)

    def test_an_update_from_a_tip_the_clone_holds_sends_what_follows_it(self) -> None:
        with gitrepo.repository() as repo:
            first = gitrepo.commit(repo, "feat: one")
            second = gitrepo.commit(repo, "feat: two")
            self.assertEqual(revisions(repo, second, first), [second])

    def test_a_tip_the_clone_has_not_fetched_is_scanned_rather_than_raising(self) -> None:
        """The crash. `rev-list <unheld>..<local>` exits 128 and took the hook with it."""
        with gitrepo.repository() as repo:
            gitrepo.commit(repo, "feat: one")
            second = gitrepo.commit(repo, "feat: two")
            self.assertIn(second, revisions(repo, second, UNHELD))

    def test_nothing_a_push_would_send_goes_unscanned_when_the_tip_is_unknown(self) -> None:
        """Skipping the scan would let `--force`, which git does not refuse, send these."""
        with gitrepo.repository() as repo:
            first = gitrepo.commit(repo, "feat: one")
            second = gitrepo.commit(repo, "feat: two")
            self.assertEqual(set(revisions(repo, second, UNHELD)), {first, second})

    def test_a_credential_is_still_found_through_an_unknown_tip(self) -> None:
        with gitrepo.repository() as repo:
            gitrepo.run(repo, "commit", "-q", "--allow-empty", "-m", f"chore: {TOKEN}")
            local = gitrepo.run(repo, "rev-parse", "HEAD")
            found = failures(repo, [gitrepo.update(local, UNHELD)])
            self.assertEqual([revision for revision, _, _ in found], [local])

    def test_a_deletion_sends_nothing(self) -> None:
        with gitrepo.repository() as repo:
            gitrepo.commit(repo, "feat: one")
            self.assertEqual(revisions(repo, ZEROES, UNHELD), [])
