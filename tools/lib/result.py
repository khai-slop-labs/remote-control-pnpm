"""Handing a capability's result back to whoever dispatched it.

The result is JSON on stdout, which the workflow writes into the step summary
and uploads as an artifact. It ends with `SENTINEL` on a line of its own.

The sentinel is there because an exit status of zero is not evidence. A step
whose program was killed, or whose output went somewhere else, exits zero with
an empty stdout, and a caller reading that would take an empty result for an
advisory list with nothing in it. The workflow requires the last line to be the
sentinel, so silence fails the run instead.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping

SENTINEL = "REMOTE CONTROL OK"


def emit(payload: Mapping[str, object]) -> None:
    """Write the result and the fixed last line the workflow checks for."""
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True))
    sys.stdout.write(f"\n{SENTINEL}\n")
    sys.stdout.flush()
