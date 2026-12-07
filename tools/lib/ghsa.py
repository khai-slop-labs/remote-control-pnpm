"""The identifier of a GitHub security advisory.

This is parsed rather than trusted because the identifier is pasted into a
request path. A value that is not of this shape would reach GitHub as some other
path, and the capability would then report on whatever answered.
"""

from __future__ import annotations

from .errors import Refused
from .take import take_exactly, take_literal

PREFIX = "GHSA-"
GROUPS = 3
GROUP_LENGTH = 4
SEPARATOR = "-"
ALPHABET = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
SHAPE = f"{PREFIX}{SEPARATOR.join(['x' * GROUP_LENGTH] * GROUPS)}"


def parse(text: str) -> str:
    """`text` if it is a GHSA identifier, and a refusal otherwise.

    Lowercase letters and digits are accepted rather than the narrower alphabet
    GitHub's own identifiers draw on, because that alphabet is not documented
    and a parse that guessed it would refuse an identifier GitHub had issued.
    """
    rest = _consume(text)
    if rest != "":
        raise Refused(f"{text!r} is not an advisory identifier; it is spelled {SHAPE}")
    return text


def _consume(text: str) -> str | None:
    """The remainder after an identifier, or nothing where there is no identifier."""
    opening = take_literal(text, PREFIX)
    if opening is None:
        return None
    _, rest = opening
    for position in range(GROUPS):
        if position > 0:
            separator = take_literal(rest, SEPARATOR)
            if separator is None:
                return None
            _, rest = separator
        group = take_exactly(rest, GROUP_LENGTH, ALPHABET)
        if group is None:
            return None
        _, rest = group
    return rest
