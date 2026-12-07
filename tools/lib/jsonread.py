"""Narrowing what came back from GitHub into the types the code then uses.

`json.loads` returns `object`, and every field read out of it is a claim about a
shape nothing here controls. These functions make each claim once, at the point
it is made, and name the field in the `Fault` they raise when it does not hold.
That is the whole value: an advisory that comes back in an unexpected shape says
which field was wrong, rather than failing later as an attribute error inside a
capability that had already begun.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .errors import Fault


def as_mapping(value: object, what: str) -> Mapping[str, object]:
    """`value` as an object, or a fault naming `what`."""
    if not isinstance(value, dict):
        raise Fault(f"{what} came back as {type(value).__name__}, and an object was expected")
    return value


def as_sequence(value: object, what: str) -> Sequence[object]:
    """`value` as an array, or a fault naming `what`."""
    if not isinstance(value, list):
        raise Fault(f"{what} came back as {type(value).__name__}, and an array was expected")
    return value


def as_str(value: object, what: str) -> str:
    """`value` as a string, or a fault naming `what`."""
    if not isinstance(value, str):
        raise Fault(f"{what} came back as {type(value).__name__}, and a string was expected")
    return value


def field(source: Mapping[str, object], name: str, what: str) -> object:
    """The value of `name`, or a fault naming `what` and the field."""
    if name not in source:
        raise Fault(f"{what} carries no {name}")
    return source[name]


def string_field(source: Mapping[str, object], name: str, what: str) -> str:
    """The value of `name` as a string, or a fault naming `what` and the field."""
    return as_str(field(source, name, what), f"{what}'s {name}")


def optional_string(source: Mapping[str, object], name: str) -> str | None:
    """The value of `name` as a string, treating an absent or null field as nothing."""
    value = source.get(name)
    return value if isinstance(value, str) else None
