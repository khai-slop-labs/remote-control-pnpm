#!/usr/bin/env python3
"""Generate the key pair that reads an embargoed result.

The private key is written to a file and the public key is printed, because that
is how each is used: the public key is pasted into a dispatch, and the private
key is read back by `tools/decrypt.py` and by nothing else. Printing the private
key instead would put it in this session's own transcript, which is one more
place it would then exist.

The key is throwaway by design. Generating a new pair per advisory, or per run,
costs one command and means a key that does leak opens one result.

Two refusals are deliberate:

- A destination inside this repository, because the repository is public and a
  private key committed to it is a private key published.
- A destination that exists, because overwriting a key silently makes every
  result sealed to it unreadable.
"""

from __future__ import annotations

import argparse
import stat
import sys
from pathlib import Path

from lib import keypair, recipient
from lib.console import say
from lib.errors import Refused

OWNER_ONLY = stat.S_IRUSR | stat.S_IWUSR
DEFAULT_NAME = "advisory-key"
REFUSED = 1


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path.home() / ".config" / "remote-control-pnpm" / DEFAULT_NAME,
        help="where the private key is written; it must not already exist",
    )
    return parser.parse_args(argv)


def write_private_key(path: Path, text: str) -> None:
    """Store the private key readable by its owner and by nobody else.

    The mode is set on the open file descriptor rather than on the path, so the
    bytes are never readable by anyone else even briefly.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        handle.write(text + "\n")
    path.chmod(OWNER_ONLY)


def require_outside_repository(path: Path) -> None:
    """Refuse a destination this repository would be able to commit."""
    repository = Path(__file__).resolve().parent.parent
    if repository in path.resolve().parents:
        raise Refused(
            f"{path} is inside {repository}, which is a public repository. "
            "Write the private key somewhere this repository cannot commit it"
        )


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    destination: Path = arguments.out
    try:
        require_outside_repository(destination)
        generated = keypair.generate()
        recipient.parse(generated.public_key)
        write_private_key(destination, generated.private_key)
    except Refused as refusal:
        say(f"REFUSED: {refusal}")
        return REFUSED
    except FileExistsError:
        say(f"REFUSED: {destination} exists. Every result sealed to it would stop opening")
        return REFUSED
    say(f"private key written to {destination}")
    say("the line below is the public half. Dispatch it as a recipient input, or")
    say("publish it with the control-key workflow once its private half is the secret")
    sys.stdout.write(generated.public_key + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
