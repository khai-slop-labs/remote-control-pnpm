"""Handing a capability's result back to whoever dispatched it.

The result goes to three places because each has a different reader:

- **stdout**, for anyone watching the run.
- **the result file**, which the workflow uploads as an artifact. That is the
  copy a caller parses, because stdout is interleaved with narration.
- **the step summary**, so the run's own page shows it.

stdout and the summary end in `SENTINEL` on a line of its own, which is their
reader's evidence that the result is whole: a stream of lines that was cut ends
somewhere other than that line, and a run that printed nothing would otherwise
read like an advisory list with nothing in it.

The result file is JSON and nothing else. A parser is the reader there, and it
needs no sentinel: a document cut anywhere fails to parse, and a zero-byte file
is not valid JSON either, so the two cases the sentinel distinguishes in a line
stream are already distinguished here. A sentinel past the closing brace would
instead make the file a syntax error that every caller has to strip a line from,
which `tools/decrypt.py` did not and so could not open its own artifact.

Workflow commands are switched off around the result, and the summary's fence is
measured against it. An advisory's summary or description is text somebody else
wrote: printed plainly, a line of it beginning with `::` is read by the runner as
a command and could mask a value, set an output or add to the path, and three
backticks inside it would close a fence of three.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

SENTINEL = "REMOTE CONTROL OK"
RESULT_FILE = "RC_RESULT"
SUMMARY_FILE = "GITHUB_STEP_SUMMARY"
BACKTICK = "`"
MINIMUM_FENCE = 3
NONCE_BYTES = 16


@dataclass(frozen=True)
class Destination:
    """Where the runner asked for the result.

    Both are absent when the program is run by hand, which is how a person and
    the tests run it. Then stdout is the only reader there is.
    """

    result_file: Path | None
    summary_file: Path | None

    @classmethod
    def from_environment(cls) -> Destination:
        return cls(result_file=_path(RESULT_FILE), summary_file=_path(SUMMARY_FILE))


def document(payload: Mapping[str, object]) -> str:
    """The result as a parser gets it: JSON, with nothing appended to it."""
    return f"{json.dumps(payload, indent=2, sort_keys=True)}\n"


def text(payload: Mapping[str, object]) -> str:
    """The result as a line stream's reader gets it: the JSON, then the sentinel."""
    return f"{document(payload)}{SENTINEL}\n"


def report(payload: Mapping[str, object], destination: Destination) -> None:
    """Write the result wherever the runner reads it."""
    streamed = text(payload)
    sys.stdout.write(_commands_off(streamed))
    sys.stdout.flush()
    if destination.result_file is not None:
        destination.result_file.write_text(document(payload), encoding="utf-8")
    if destination.summary_file is not None:
        fence = _fence(streamed)
        with destination.summary_file.open("a", encoding="utf-8") as summary:
            summary.write(f"{fence}json\n{streamed}{fence}\n")


def _path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value) if value else None


def _commands_off(body: str) -> str:
    """`body` between a matched pair of stop-commands markers.

    The marker holds a fresh random token, so text inside the result cannot
    close the pair enclosing it and resume being read as commands.
    """
    nonce = f"stop-{secrets.token_hex(NONCE_BYTES)}"
    return f"::stop-commands::{nonce}\n{body}::{nonce}::\n"


def _fence(body: str) -> str:
    """A fence of more backticks than `body`'s longest run of them."""
    longest = 0
    run = 0
    for character in body:
        run = run + 1 if character == BACKTICK else 0
        longest = max(longest, run)
    return BACKTICK * max(MINIMUM_FENCE, longest + 1)
