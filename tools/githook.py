#!/usr/bin/env python3
"""What the git hooks run.

Every hook in `.githooks/` is a wrapper that names a subcommand here, so the
checks live in `tools/lib/`, where mypy reads them and the tests exercise them,
rather than in shell that neither tool can see.

The hooks run at the three moments something can still be stopped, and this
repository being public is what makes all three worth having.

- `pre-commit` scans the staged patch for a credential, while the fix is still
  `git reset` rather than a rebase.
- `commit-msg` runs the message checks on the message being written.
- `pre-push` runs both again over every commit the push would send, because a
  rebase, a cherry-pick, an amend, a merge, a clone that never installed the
  hooks, and `--no-verify` each write a commit the first two never saw.

Each scan reads a commit's message and the lines it adds, never the lines it
removes. A patch that takes a token out of a file holds that token on its
removed lines, and rejecting that patch would leave no way to fix a leak.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lib import commit_message, layout, pushed_commits, staged
from lib.commit_checks import CHECKS
from lib.console import say


def commit_msg(message_file: Path) -> int:
    message = commit_message.from_file(message_file)

    # Git rejects an empty message on its own, and a message of nothing but
    # comments reads as empty here too.
    if not message.subject:
        return 0

    for check in CHECKS:
        report = check(message)
        if report is not None:
            say(report)
            return 1

    return 0


def pre_commit(repo: Path) -> int:
    report = staged.leaks(repo)
    if report is None:
        return 0
    say(report)
    return 1


def pre_push(repo: Path, lines: list[str]) -> int:
    failures = pushed_commits.failures(repo, lines)
    if not failures:
        return 0
    say(f"✖ Push rejected: {len(failures)} commit(s) must not be published as they stand.\n")
    for revision, subject, report in failures:
        say(f"── {revision[:12]} {subject}")
        say(report)
        say("")
    say("Rewrite them with `git rebase -i`, then push again.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=None, help="the checkout to read")
    subcommands = parser.add_subparsers(dest="hook", required=True)

    commit = subcommands.add_parser("commit-msg", help="check the message about to be written")
    commit.add_argument("message_file", type=Path)
    commit.set_defaults(hook="commit-msg")

    subcommands.add_parser("pre-commit", help="scan the staged patch for a credential")
    subcommands.add_parser("pre-push", help="check the commits being pushed, read on stdin")

    arguments = parser.parse_args(argv)
    repo = arguments.repo if arguments.repo is not None else layout.repository_root()
    if arguments.hook == "commit-msg":
        return commit_msg(arguments.message_file)
    if arguments.hook == "pre-commit":
        return pre_commit(repo)
    return pre_push(repo, sys.stdin.read().splitlines())


if __name__ == "__main__":
    sys.exit(main())
