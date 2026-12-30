#!/usr/bin/env python3
"""Print the public half of the key this control opens sealed inputs with.

This is the one program here that reads the control's private key and the one
that runs in a workflow holding it. It prints the public half and nothing else:
that half only encrypts, so a public run may carry it, and whoever seals a
request needs it.

It is derived rather than stored. A copy committed beside the secret would
survive a rotation the secret did not, and a dispatcher would go on sealing to a
key the control no longer holds, with nothing saying so until a request failed
to open.

No refusal here quotes the secret. A key that is malformed is still a key, and a
message naming the bytes that were right would publish them.
"""

from __future__ import annotations

import sys

from lib import env, keypair
from lib.console import say
from lib.errors import Fault, Refused

CONTROL_KEY = "RC_CONTROL_KEY"
REFUSED = 1
FAULT = 3


def main(argv: list[str] | None = None) -> int:
    if (sys.argv[1:] if argv is None else argv) != []:
        say("usage: control_key.py")
        return FAULT
    try:
        public_key = keypair.public_of(env.required(CONTROL_KEY))
    except Refused as refusal:
        say(f"REFUSED: {refusal}")
        return REFUSED
    except Fault as fault:
        say(f"FAULT: {fault}")
        return FAULT
    say("seal a dispatch input to the key below, with tools/seal.py")
    sys.stdout.write(public_key + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
