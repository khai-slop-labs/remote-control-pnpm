"""The two ways a capability stops.

The distinction is who has to act, and it is the whole reason there are two:

- `Refused` is the remote control working. An input was not of the shape the
  capability accepts, or the act was one this remote control does not perform.
  The caller reads the message and asks for something else.
- `Fault` is the remote control broken. GitHub answered in a shape nothing here
  anticipated, or a value the workflow is responsible for setting was absent.
  Nobody should retry a fault; it is a bug here or an outage there.

A capability that cannot tell which of the two it met raises `Fault`, because a
refusal claims to have understood the request and that claim would be false.
"""

from __future__ import annotations


class Refused(Exception):
    """The request was understood and is not one this remote control performs."""


class Fault(Exception):
    """Something here or at GitHub is broken, and the request was not answered."""
