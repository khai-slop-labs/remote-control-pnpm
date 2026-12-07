#!/usr/bin/env python3
"""What the git hooks run.

Every hook in `.githooks/` is a wrapper that names a subcommand here, so the
checks live in `tools/lib/`, where mypy reads them and the tests exercise them,
rather than in shell that neither tool can see.

The two hooks run the same checks at the two moments a message can still be
changed. `commit-msg` stops the commit being written. `pre-push` stops a message
that reached the branch another way, which is every way but one: a rebase, a
cherry-pick, an amend, a merge, a clone that never installed the hooks, and
`git commit --no-verify`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lib import commit_message, layout, pushed_commits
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


def pre_push(repo: Path, lines: list[str]) -> int:
    failures = pushed_commits.failures(repo, lines)
    if not failures:
        return 0
    say(f"✖ Push rejected: {len(failures)} commit message(s) would not pass the commit-msg check.\n")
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

    subcommands.add_parser("pre-push", help="check the messages of the commits being pushed, read on stdin")

    arguments = parser.parse_args(argv)
    repo = arguments.repo if arguments.repo is not None else layout.repository_root()
    if arguments.hook == "commit-msg":
        return commit_msg(arguments.message_file)
    return pre_push(repo, sys.stdin.read().splitlines())


if __name__ == "__main__":
    sys.exit(main())
