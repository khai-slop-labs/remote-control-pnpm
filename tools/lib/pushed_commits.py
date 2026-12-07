"""Which commits a push would send, and whether each of them may be published.

`commit-msg` can be bypassed and can be missed. `git commit --no-verify` skips
it, a clone that has not run `just install-git-hooks` never had it, and a
rebase, a cherry-pick, an amend of an older commit and a merge all write
messages without calling it. So the same checks run again at the push, which is
the last moment a message can be rewritten without rewriting published history.

A push is the last moment content can be stopped, so each commit's message and
added lines are scanned for a credential. That scan cannot live in `commit-msg`
alone, which is handed a message and never sees a file, and `pre-commit` can be
skipped with the same flag that skips `commit-msg`.

The report names every commit that failed rather than stopping at the first,
because the fix is an interactive rebase and whoever is about to do one wants
the whole list before starting.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from . import patch, secrets
from .commit_checks import CHECKS
from .commit_message import from_stored
from .gitcmd import git_output

DELETED = "(delete)"
ZERO = "0"
SEPARATOR = "\x00"
NEW_BRANCH_LIMIT = 200


def updates(lines: Iterable[str]) -> Iterator[tuple[str, str]]:
    """What `pre-push` is fed: `<local-ref> <local-sha> <remote-ref> <remote-sha>`.

    A line of fewer than four fields is not an update git wrote, so it is left
    alone rather than guessed at.
    """
    for line in lines:
        fields = line.split()
        if len(fields) >= 4:
            yield fields[1], fields[3]


def is_absent(sha: str) -> bool:
    """Whether git spelled this side of the update as the all-zero object.

    Git writes it for a ref that does not exist: on the local side that is a
    deletion, and on the remote side a branch the remote has never seen.
    """
    return sha == "" or set(sha) == {ZERO}


def revisions(repo: Path, local: str, remote: str) -> list[str]:
    """The commits this update would send, newest first.

    A branch the remote does not have yet is cut to what no remote holds, so a
    first push of a fork does not re-check the whole history it was forked from.
    """
    if is_absent(local):
        return []
    if is_absent(remote):
        listed = ["rev-list", f"--max-count={NEW_BRANCH_LIMIT}", local, "--not", "--remotes"]
    else:
        listed = ["rev-list", f"{remote}..{local}"]
    return [line for line in git_output(listed, cwd=repo).split("\n") if line]


def message(repo: Path, revision: str) -> str:
    """The stored message of one commit, as git cleaned it up when it was written."""
    return git_output(["log", "-1", "--format=%B", revision], cwd=repo)


def published(repo: Path, revision: str) -> str:
    """Everything one commit would publish: its message, and the lines it adds.

    A merge commit shows no patch of its own here, and adds no content of its
    own either, so there is nothing of it left unscanned.
    """
    shown = git_output(["show", "--format=", "--no-color", "--no-ext-diff", revision], cwd=repo)
    return f"{message(repo, revision)}\n{patch.added(shown)}"


def subject(repo: Path, revision: str) -> str:
    """The one-line summary git shows for a commit, for naming it in a report."""
    return git_output(["log", "-1", "--format=%s", revision], cwd=repo).strip()


def failures(repo: Path, lines: Iterable[str]) -> list[tuple[str, str, str]]:
    """Every commit a push would send that a check rejects.

    Each entry is the commit, its subject, and the first report against it. A
    commit is listed once: the reports after the first are about a commit that
    is being rewritten anyway. The credential scan runs before the message
    checks, because a leak is the one finding that a rewrite alone does not fix.
    """
    found: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for local, remote in updates(lines):
        for revision in revisions(repo, local, remote):
            if revision in seen:
                continue
            seen.add(revision)
            leaked = secrets.report(secrets.findings(published(repo, revision)))
            if leaked is not None:
                found.append((revision, subject(repo, revision), leaked))
                continue
            stored = from_stored(message(repo, revision))
            if not stored.subject:
                continue
            for check in CHECKS:
                report = check(stored)
                if report is not None:
                    found.append((revision, subject(repo, revision), report))
                    break
    return found
