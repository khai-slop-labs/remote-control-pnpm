#!/usr/bin/env python3
"""Perform one advisory capability, as the workflow that dispatched it asked.

The subcommand is the only thing this reads from its arguments. Every value a
dispatch carried arrives in the environment, set by the workflow's `env:` block,
so no input is ever pasted into a command line or a shell. `lib/env.py` is the
only place those are read, and it refuses a value of the wrong shape there.

A workflow and a subcommand are named for each other: `advisory-<name>.yaml`
dispatches `<name>`. `tests/test_workflows.py` holds the two sets equal, so a
capability cannot be added to one and left out of the other.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping

from lib import env, ghsa, keypair, reach, recipient, result, sealed, target
from lib.advisories import Capabilities
from lib.console import say
from lib.errors import Fault, Refused
from lib.github import Client, urllib_transport
from lib.redaction import was_redacted, was_sealed

TOKEN = "RC_TOKEN"
REPOSITORY = "RC_REPOSITORY"
CONTROL_PRIVATE = "RC_CONTROL_PRIVATE"
GHSA = "RC_GHSA"
CONFIRM = "RC_CONFIRM"
STATE = "RC_STATE"
FIELDS = "RC_FIELDS"
BODY = "RC_BODY"
RECIPIENT = "RC_RECIPIENT"
CONTROL_KEY = "RC_CONTROL_KEY"

REFUSED = 1
UNPROVEN = 2
FAULT = 3


def _list(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.list(env.optional(STATE))


def _get(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.get(ghsa.parse(env.required(GHSA)))


def _draft_create(capabilities: Capabilities) -> Mapping[str, object]:
    text, confidential = _opened(env.required(FIELDS), "draft-create", None)
    return capabilities.create_draft(_fields(text), confidential=confidential)


def _draft_update(capabilities: Capabilities) -> Mapping[str, object]:
    identifier = ghsa.parse(env.required(GHSA))
    text, confidential = _opened(env.required(FIELDS), "draft-update", identifier)
    return capabilities.update(identifier, _fields(text), confidential=confidential)


def _publish(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.publish(
        ghsa.parse(env.required(GHSA)),
        confirmed=ghsa.parse(env.required(CONFIRM)),
    )


def _close(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.close(ghsa.parse(env.required(GHSA)))


def _request_cve(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.request_cve(ghsa.parse(env.required(GHSA)))


def _fork_create(capabilities: Capabilities) -> Mapping[str, object]:
    return capabilities.create_fork(ghsa.parse(env.required(GHSA)))


def _comment_create(capabilities: Capabilities) -> Mapping[str, object]:
    identifier = ghsa.parse(env.required(GHSA))
    # Optional so that an empty body is refused rather than faulted. An empty one
    # is the dispatcher's to fix, and a fault is this program saying nobody should
    # retry, which is the wrong thing to say about the one input they can correct.
    body, confidential = _opened(env.optional(BODY) or "", "comment-create", identifier)
    return capabilities.create_comment(identifier, body, confidential=confidential)


COMMANDS: Mapping[str, Callable[[Capabilities], Mapping[str, object]]] = {
    "list": _list,
    "get": _get,
    "draft-create": _draft_create,
    "draft-update": _draft_update,
    "publish": _publish,
    "close": _close,
    "request-cve": _request_cve,
    "fork-create": _fork_create,
    "comment-create": _comment_create,
}


def _opened(text: str, capability: str, identifier: str | None) -> tuple[str, bool]:
    """An input as the capability reads it, and whether it arrived sealed.

    An input in the clear passes through, so a dispatcher who was never told
    about sealing is unaffected. A sealed one is opened with the control's own
    key, which reaches this program as a repository secret and is the only thing
    that can read it. Nothing about the opened text, and nothing recovered from
    a failure to open it, is reported: the log this runs in is public, and that
    is the whole reason the input was sealed.
    """
    if not sealed.is_sealed(text):
        return text, False
    stored = env.optional(CONTROL_KEY)
    if stored is None:
        raise Refused(
            f"this input is sealed and {CONTROL_KEY} is not set, so nothing in this run can "
            "open it. Either dispatch the input in the clear or set that repository secret"
        )
    opened = sealed.open_request(text, keypair.parse_private(stored), capability, identifier)
    try:
        return opened.decode(), True
    except UnicodeDecodeError as failure:
        raise Refused(f"the sealed input of {capability} did not hold text") from failure


def _fields(text: str) -> Mapping[str, object]:
    """The JSON object a write carries, parsed here rather than by the shell."""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as failure:
        raise Refused(f"{FIELDS} is not JSON: {failure}") from failure
    if not isinstance(parsed, dict):
        raise Refused(f"{FIELDS} is a JSON object of fields, not {type(parsed).__name__}")
    return parsed


def capabilities() -> Capabilities:
    """What the workflow set, read once."""
    named = env.optional(RECIPIENT)
    return Capabilities(
        client=Client(token=env.required(TOKEN), transport=urllib_transport),
        repository=target.parse(env.optional(REPOSITORY)),
        control_is_private=env.flag(CONTROL_PRIVATE),
        recipient=recipient.parse(named) if named else None,
    )


def _proof(reported: Mapping[str, object]) -> int:
    """Zero, unless a listing failed to establish that the token can see a report.

    The result is written before this is read, so a caller gets the listing and
    the reason together. The run still fails, because an agent that treats an
    unproven empty queue as an empty queue stops looking for reports.
    """
    unproven = reach.unproven_reason(reported)
    if unproven is None:
        return 0
    say(f"UNPROVEN: {unproven}")
    return UNPROVEN


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) != 1 or arguments[0] not in COMMANDS:
        say(f"usage: advisory.py {{{','.join(COMMANDS)}}}")
        return FAULT
    name = arguments[0]
    try:
        reported = COMMANDS[name](capabilities())
    except Refused as refusal:
        say(f"REFUSED: {refusal}")
        return REFUSED
    except Fault as fault:
        say(f"FAULT: {fault}")
        return FAULT
    if was_redacted(reported):
        say(
            "the result is cut: this advisory is embargoed and this run's log is not private. "
            f"Dispatch a {RECIPIENT.lower()} key to receive the rest encrypted"
        )
    if was_sealed(reported):
        say("the embargoed fields are sealed; open them with tools/decrypt.py")
    result.report(reported, result.Destination.from_environment())
    return _proof(reported)


if __name__ == "__main__":
    sys.exit(main())
