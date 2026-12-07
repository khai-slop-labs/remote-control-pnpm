"""Where this checkout is.

The tests read the workflow files to hold them to the invariants the README
states, so they need the checkout's root rather than the working directory the
run happened to start in.
"""

from __future__ import annotations

from pathlib import Path

WORKFLOWS = ".github/workflows"


def repository_root() -> Path:
    """The checkout holding this module, found by its own path rather than by git."""
    return Path(__file__).resolve().parents[2]


def workflows() -> list[Path]:
    """Every workflow file, sorted, so a report of them is the same twice over."""
    return sorted((repository_root() / WORKFLOWS).glob("*.yaml"))
