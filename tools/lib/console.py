"""Writing to whoever is reading the run.

Narration goes to stderr: which capability was asked for, what was refused and
why, which request was sent. stdout carries only a capability's result, so the
workflow can redirect it into the step summary and an artifact without catching
commentary, and an explanation cannot end up inside the result a caller parses.

Nothing here writes to stdout. The one place that does is `lib/result.py`, which
writes the result. Ruff's `T20` rules reject `print` so that neither channel is
chosen by accident.
"""

from __future__ import annotations

import sys

COMMAND_PREFIX = "::"
INDENT = "  "


def say(message: str = "") -> None:
    """Tell the reader something. Never the caller parsing stdout."""
    sys.stderr.write(f"{_plain(message)}\n")
    sys.stderr.flush()


def _plain(message: str) -> str:
    """`message` with every line a runner would read as a command indented away.

    Narration quotes what GitHub said went wrong, and GitHub's message can carry
    text from the dispatch's own payload. A runner reads a line beginning with
    `::` as a workflow command wherever in a log it appears, stderr included, so
    the result is not the only channel that has to be held to text.
    """
    return "\n".join(f"{INDENT}{line}" if line.startswith(COMMAND_PREFIX) else line for line in message.split("\n"))
