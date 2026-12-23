"""A throwaway repository, for the checks that read one with git rather than by hand.

`pushed_commits` is the one module whose questions only git can answer: which
commits an update would send, and what each of them holds. Every function of it
that asks git was untested until a `rev-list` that exits 128 reached a hook, so
these exist to let a test ask the real git the same question.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

UNHELD = "deadbeef" * 5
"""A well-formed object name no repository these tests build holds."""

SETUP = (
    ("init", "-q", "-b", "master"),
    ("config", "user.email", "tests@example.invalid"),
    ("config", "user.name", "The tests"),
    ("config", "commit.gpgsign", "false"),
)


def run(repo: Path, *args: str) -> str:
    """Run git in `repo` and hand back its output, raising where git failed."""
    done = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return done.stdout.strip()


@contextmanager
def repository() -> Iterator[Path]:
    """A repository holding no commits, removed when the block ends."""
    with TemporaryDirectory() as where:
        repo = Path(where)
        for arguments in SETUP:
            run(repo, *arguments)
        yield repo


def commit(repo: Path, subject: str) -> str:
    """One commit carrying no changes, and the object name git wrote it under."""
    run(repo, "commit", "-q", "--allow-empty", "-m", subject)
    return run(repo, "rev-parse", "HEAD")


def update(local: str, remote: str, ref: str = "refs/heads/master") -> str:
    """One line of what git feeds `pre-push` on standard input."""
    return f"{ref} {local} {ref} {remote}"
