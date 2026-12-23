"""Running `git` and reading its output."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitError(Exception):
    """A `git` invocation that exited non-zero."""


def git_succeeds(args: list[str], cwd: Path | None = None) -> bool:
    """Whether `git` exited zero, for a question whose answer is the status.

    `git_output` raises on a non-zero exit, which is what a caller reading the
    output wants and the opposite of what a caller asking a yes-or-no question
    wants. `cat-file -e` reports a missing object by exiting non-zero and
    writing nothing at all, so asking it through `git_output` turns "no" into an
    exception.
    """
    process = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    return process.returncode == 0


def git_output(args: list[str], cwd: Path | None = None) -> str:
    """Run `git` with the given arguments and return its standard output.

    The output keeps whatever trailing newline git wrote. A caller comparing a
    commit message needs those bytes; a caller reading one line strips them.
    """
    process = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if process.returncode != 0:
        command = " ".join(["git", *args])
        raise GitError(f"{command} exited {process.returncode}: {process.stderr.strip()}")
    return process.stdout
