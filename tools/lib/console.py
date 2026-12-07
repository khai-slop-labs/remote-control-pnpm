"""Writing to whoever is reading the run.

Narration goes to stderr: which capability was asked for, what was refused and
why, which request was sent. stdout carries only a capability's result, so the
workflow can redirect it into the step summary and an artifact without catching
commentary, and an explanation cannot end up inside the result a caller parses.

Nothing here writes to stdout. The one place that does is `lib/result.py`, which
writes the result and the fixed last line the workflow checks for. Ruff's `T20`
rules reject `print` so that neither channel is chosen by accident.
"""

from __future__ import annotations

import sys


def say(message: str = "") -> None:
    """Tell the reader something. Never the caller parsing stdout."""
    sys.stderr.write(f"{message}\n")
    sys.stderr.flush()
