"""The staged patch, scanned in a repository built for the test.

Every credential here is assembled rather than written, so this file holds no
literal its own `pre-commit` would find.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from lib.staged import leaks

BODY = "A1b2C3d4E5f6G7h8I9j0"
TOKEN = "ghp_" + BODY


def git(repo: Path, *arguments: str) -> None:
    subprocess.run(["git", "-C", str(repo), *arguments], check=True, capture_output=True)


class Repository:
    """A repository with one staged file, torn down with the test."""

    def __init__(self, content: str, committed: str | None = None) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name)
        git(self.path, "init", "-q", "-b", "master")
        git(self.path, "config", "user.name", "A Tester")
        git(self.path, "config", "user.email", "tester@example.com")
        if committed is not None:
            (self.path / "config.py").write_text(committed, encoding="utf-8")
            git(self.path, "add", "config.py")
            git(self.path, "commit", "-q", "--no-verify", "-m", "chore: the starting point")
        (self.path / "config.py").write_text(content, encoding="utf-8")
        git(self.path, "add", "config.py")

    def __enter__(self) -> Path:
        return self.path

    def __exit__(self, *_: object) -> None:
        self.directory.cleanup()


class Leaks(unittest.TestCase):
    def test_a_staged_credential_is_reported(self) -> None:
        with Repository(f'TOKEN = "{TOKEN}"\n') as repo:
            report = leaks(repo)
            assert report is not None
            self.assertIn("a GitHub personal access token", report)

    def test_the_credential_itself_is_not_in_the_report(self) -> None:
        with Repository(f'TOKEN = "{TOKEN}"\n') as repo:
            report = leaks(repo)
            assert report is not None
            self.assertNotIn(BODY, report)

    def test_staging_the_removal_of_a_credential_is_not_rejected(self) -> None:
        with Repository("TOKEN = read_it_from_the_environment()\n", committed=f'TOKEN = "{TOKEN}"\n') as repo:
            self.assertIsNone(leaks(repo))

    def test_an_ordinary_change_is_not_rejected(self) -> None:
        with Repository("VALUE = 2\n", committed="VALUE = 1\n") as repo:
            self.assertIsNone(leaks(repo))

    def test_nothing_staged_is_nothing_to_report(self) -> None:
        with Repository("VALUE = 1\n", committed="VALUE = 1\n") as repo:
            self.assertIsNone(leaks(repo))
