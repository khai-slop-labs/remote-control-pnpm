"""Reading one header out of an answer GitHub gave.

A header's name is case-insensitive, and nothing here controls the casing an
HTTP client hands back: one library lowercases every name, another preserves
what the server sent. A lookup that assumed either would find the header under
one client and miss it under the other, and missing it is silent, because an
absent header and an unread one look alike to the caller.
"""

from __future__ import annotations

from collections.abc import Mapping


def header_value(headers: Mapping[str, str], wanted: str) -> str | None:
    """The value of `wanted`, matched without regard to case, or nothing."""
    lowered = wanted.lower()
    for name, value in headers.items():
        if name.lower() == lowered:
            return value
    return None
