"""Reading the cursor for the next page out of GitHub's `Link` header.

The advisories endpoint pages by cursor, not by number. A `page` parameter on it
is ignored and answered with the first page again, so a loop that counted pages
re-read one page until it gave up and called a small repository too large. The
cursor for the page after this one arrives in a `Link` header, inside a URL
marked `rel="next"`.

Only the cursor is taken from that header. The URL around it is discarded rather
than requested, so a header naming another host cannot move a capability's
requests to it. The cursor is then held to the alphabet GitHub sends, because it
goes back into a query this builds, where a value carrying `&` or `#` would add
a parameter nobody wrote.

A header with no next link is the last page. A next link this cannot read a
cursor out of is a fault, not a last page: treating it as one would report fewer
advisories than exist and say nothing about it, which is the failure the cursor
is being followed to fix.
"""

from __future__ import annotations

from string import ascii_letters, digits

from .errors import Fault
from .take import Taken, take_literal, take_until, take_while

CURSOR = "after"
"""The query parameter GitHub's next link carries the cursor in."""

NEXT = "next"
"""The relation naming the page after this one."""

CURSOR_ALPHABET = frozenset(f"{ascii_letters}{digits}-_.~%=")
"""What a cursor may hold: the unreserved characters, percent-encoding, padding."""

CURSOR_LIMIT = 256
"""Longer than any cursor GitHub sends, so a longer one is not one."""

SEPARATORS = frozenset(", \t")


def next_cursor(header: str | None) -> str | None:
    """The cursor the `rel="next"` link names, or nothing when there is no such link."""
    remainder = header or ""
    while remainder:
        taken = take_link(remainder)
        if taken is None:
            return None
        (url, relation), remainder = taken
        if relation == NEXT:
            return cursor_in(url)
    return None


def take_link(text: str) -> tuple[tuple[str, str], str] | None:
    """Take one `<url>; rel="name"` entry, giving `(url, name)` and the remainder."""
    rest = _skip(text, SEPARATORS)
    opened = take_literal(rest, "<")
    if opened is None:
        return None
    url_and_rest = take_until(opened[1], ">")
    if url_and_rest is None:
        return None
    url, rest = url_and_rest
    closed = take_literal(rest, ">")
    if closed is None:
        return None
    parameters, rest = _take_parameters(closed[1])
    return (url, _relation(parameters)), rest


def cursor_in(url: str) -> str:
    """The `after` cursor in `url`, or a fault naming why this link had none."""
    query = take_until(url, "?")
    if query is None:
        raise Fault("GitHub's next page link carries no query to read a cursor from")
    for parameter in query[1].removeprefix("?").split("&"):
        name, _, value = parameter.partition("=")
        if name == CURSOR:
            return _checked(value)
    raise Fault(f"GitHub's next page link names no {CURSOR} cursor")


def _checked(cursor: str) -> str:
    if not cursor or len(cursor) > CURSOR_LIMIT:
        raise Fault("GitHub's next page cursor is empty or longer than one it sends")
    taken = take_while(cursor, CURSOR_ALPHABET)
    if taken is None or taken[1]:
        raise Fault("GitHub's next page cursor holds a character a query may not carry")
    return cursor


def _skip(text: str, allowed: frozenset[str]) -> str:
    taken = take_while(text, allowed)
    return taken[1] if taken is not None else text


def _take_parameters(text: str) -> tuple[str, str]:
    """Take a link's parameters, which end at the comma before the next link."""
    taken: Taken = take_until(text, ",")
    return taken if taken is not None else (text, "")


def _relation(parameters: str) -> str:
    """The `rel` a link's parameters name, lowercased, or the empty string."""
    for parameter in parameters.split(";"):
        name, _, value = parameter.partition("=")
        if name.strip().lower() == "rel":
            return value.strip().strip('"').lower()
    return ""
