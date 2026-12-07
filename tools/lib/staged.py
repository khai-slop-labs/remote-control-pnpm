"""What is staged, scanned before the commit holds it.

`pre-push` is the last gate, but it is not the right place to learn that a file
holds a token: by then the token is in a commit, the fix is a rebase, and the
whole branch has to be rewritten. `pre-commit` reads the same scan over the
staged patch, so the answer arrives while the fix is still `git reset`.
"""

from __future__ import annotations

from pathlib import Path

from . import patch, secrets
from .gitcmd import git_output


def diff(repo: Path) -> str:
    """The staged patch, as `git diff --cached` writes it."""
    return git_output(["diff", "--cached", "--no-color", "--no-ext-diff"], cwd=repo)


def leaks(repo: Path) -> str | None:
    """What to print for a credential in what is staged, or nothing."""
    return secrets.report(secrets.findings(patch.added(diff(repo))))
