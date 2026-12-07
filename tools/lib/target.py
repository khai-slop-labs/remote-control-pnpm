"""The repository whose advisories this remote control serves.

It is pinned here rather than taken as a dispatch input, and that is the point
of the file. The token the capabilities run with is the owner's, and a dispatch
is a message from whoever could reach the control repository. An input naming
the repository would let one of them aim that token at a repository the owner
never meant to act on, which is a wider capability than any of the workflows
here claim to offer.

Adding a repository is a commit, reviewed like any other.
"""

from __future__ import annotations

from .errors import Refused

ALLOWED = frozenset({"pnpm/pnpm"})
DEFAULT = "pnpm/pnpm"


def parse(text: str | None) -> str:
    """`text` if this remote control serves it, the default where there is none."""
    if text is None:
        return DEFAULT
    if text not in ALLOWED:
        listed = ", ".join(sorted(ALLOWED))
        raise Refused(f"this remote control does not serve {text!r}; it serves: {listed}")
    return text
