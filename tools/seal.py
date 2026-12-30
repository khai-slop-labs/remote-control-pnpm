#!/usr/bin/env python3
"""Seal a dispatch input to the control's key, so a public run log cannot read it.

This runs where the text is written and never in a workflow. What it prints is
ciphertext for one capability and one advisory: pasted into any other dispatch it
fails to open rather than being read as that dispatch's input.

The control's public key is printed by the `control-key` workflow, which derives
it from the secret the capabilities open sealed inputs with. Fetch it from that
run rather than keeping a copy, because a copy outlives the rotation that
replaces the secret and nothing says so until a request stops opening.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lib import ghsa, keyprefix, recipient, sealed
from lib.console import say
from lib.errors import Fault, Refused

REFUSED = 1
FAULT = 3
NEEDS_ADVISORY = frozenset({"comment-create", "draft-update"})
"""The sealing capabilities that act on an advisory that already exists."""


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capability", required=True, help="the capability this input is for")
    parser.add_argument("--key", required=True, type=Path, help="a file holding the control's public key")
    parser.add_argument("--ghsa", default=None, help="the advisory, where the capability acts on one")
    parser.add_argument(
        "--in",
        dest="source",
        type=Path,
        default=None,
        help="a file holding the text to seal; standard input is read when this is left out",
    )
    return parser.parse_args(argv)


def read_public_key(path: Path) -> str:
    """The control's public key, refusing the half that must never be copied.

    A private key pasted here would be refused by its prefix anyway. It is named
    first and by itself because the two halves are one command apart, and a
    person who has just mixed them up should be told which mistake they made.
    """
    text = path.read_text(encoding="utf-8").strip()
    if text.startswith(keyprefix.PRIVATE):
        raise Refused(
            f"{path} holds the private half, which opens every request ever sealed to it. "
            "Seal to the public key the control-key workflow prints, and move that file "
            "somewhere only its owner reads"
        )
    return text


def require_advisory(capability: str, identifier: str | None) -> str | None:
    """The advisory this input is bound to, checked against what the capability acts on."""
    if capability not in sealed.SEALS_INPUT:
        listed = ", ".join(sorted(sealed.SEALS_INPUT))
        raise Refused(f"{capability} takes no sealed input; the ones that do are: {listed}")
    if capability in NEEDS_ADVISORY:
        if identifier is None:
            raise Refused(f"{capability} acts on one advisory, so --ghsa names which")
        return ghsa.parse(identifier)
    if identifier is not None:
        raise Refused(f"{capability} creates the advisory, so there is no identifier to bind to yet")
    return None


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        identifier = require_advisory(arguments.capability, arguments.ghsa)
        control = recipient.parse(read_public_key(arguments.key))
        plaintext = arguments.source.read_bytes() if arguments.source else sys.stdin.buffer.read()
        if not plaintext.strip():
            raise Refused("there is nothing to seal; the text was empty")
        written = sealed.seal_request(plaintext, control, arguments.capability, identifier)
    except Refused as refusal:
        say(f"REFUSED: {refusal}")
        return REFUSED
    except Fault as fault:
        say(f"FAULT: {fault}")
        return FAULT
    except OSError as failure:
        say(f"REFUSED: {failure}")
        return REFUSED
    say(f"sealed {len(plaintext)} bytes for {arguments.capability}; dispatch the line below")
    sys.stdout.write(written + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
