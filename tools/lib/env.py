"""Reading what the workflow set, and refusing a value of the wrong shape.

Every value a dispatch carries reaches this program as an environment variable
and never as text pasted into a script, so the shell never sees an input at all
and these functions are the only place an input is read.

A missing variable is a `Fault` rather than a `Refused`: the caller did not fail
to supply it, the workflow failed to pass it on.
"""

from __future__ import annotations

import os

from .errors import Fault, Refused

TRUE = "true"
FALSE = "false"


def required(name: str) -> str:
    """The value of `name`, which the workflow is responsible for setting."""
    value = os.environ.get(name)
    if value is None or value == "":
        raise Fault(f"the workflow did not set {name}")
    return value


def optional(name: str) -> str | None:
    """The value of `name`, or nothing where a dispatch left the input empty."""
    value = os.environ.get(name)
    return value if value else None


def flag(name: str) -> bool:
    """The value of `name`, which has to be spelled exactly `true` or `false`.

    A flag is read from `github.event.repository.private` and the like, whose
    spelling GitHub fixes. Accepting anything else would turn a renamed context
    value, which arrives as the empty string, into a silent `false`, and the one
    flag read here decides whether embargoed text may be written to a log.
    """
    value = required(name)
    if value == TRUE:
        return True
    if value == FALSE:
        return False
    raise Fault(f"{name} is {value!r}, and a flag is {TRUE!r} or {FALSE!r}")


def one_of(name: str, allowed: frozenset[str]) -> str:
    """The value of `name`, which has to be one of `allowed`."""
    value = required(name)
    if value not in allowed:
        listed = ", ".join(sorted(allowed))
        raise Refused(f"{name} is {value!r}, and has to be one of: {listed}")
    return value
