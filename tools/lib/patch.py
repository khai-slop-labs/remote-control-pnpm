"""The lines a patch adds, which are the only ones that publish anything.

A credential scan reads these and not the patch. A patch that takes a token out
of a file holds that token on its removed lines, so a scan of the whole patch
would reject the very commit that fixes the leak, and the only way past it would
be the flag that turns every check off.

A context line is left out for the same reason: it is already in the history, so
a commit that merely touches the line above it publishes nothing new.
"""

from __future__ import annotations

ADDED = "+"
FILE_HEADER = "+++"


def added(patch: str) -> str:
    """The content of `patch`'s added lines, each without its marker."""
    return "\n".join(
        line.removeprefix(ADDED)
        for line in patch.split("\n")
        if line.startswith(ADDED) and not line.startswith(FILE_HEADER)
    )
