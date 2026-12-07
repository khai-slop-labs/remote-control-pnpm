#!/usr/bin/env python3
"""Open the sealed fields of a result and print the whole advisory.

The input is a result document as a capability wrote it, downloaded from the
run's artifact or copied out of its log. Every sealed object in it is opened
with the private key and replaced by the fields it held, so what this prints is
the record the capability would have reported had nothing been embargoed.

The document is walked rather than pattern-matched at one depth, because a
result holds a sealed object at the top for one advisory and one per element for
a listing.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from cryptography.hazmat.primitives import hpke
from lib import keypair, redaction, sealed
from lib.console import say
from lib.errors import Fault, Refused

INDENT = 2
REFUSED = 1
FAULT = 3


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path, help="the result document to open")
    parser.add_argument(
        "--key",
        type=Path,
        required=True,
        help="the private key file tools/keygen.py wrote",
    )
    return parser.parse_args(argv)


def opened(document: object, private_key: hpke.MLKEM768X25519PrivateKey) -> object:
    """`document` with every sealed object replaced by the fields it held."""
    if isinstance(document, Mapping):
        if redaction.SEALED_NOTE in document:
            return _open_record(document, private_key)
        return {name: opened(value, private_key) for name, value in document.items()}
    if isinstance(document, Sequence) and not isinstance(document, str | bytes):
        return [opened(element, private_key) for element in document]
    return document


def _open_record(record: Mapping[str, object], private_key: hpke.MLKEM768X25519PrivateKey) -> Mapping[str, object]:
    envelope = record[redaction.SEALED_NOTE]
    if not isinstance(envelope, Mapping):
        raise Refused("a sealed field of this result is not an object")
    whole = {name: value for name, value in record.items() if name != redaction.SEALED_NOTE}
    whole.update(_fields(envelope, private_key))
    return whole


def _fields(envelope: Mapping[str, object], private_key: hpke.MLKEM768X25519PrivateKey) -> Mapping[str, object]:
    identifier = envelope.get("ghsa_id")
    ciphertext = envelope.get("ciphertext")
    if not isinstance(identifier, str) or not isinstance(ciphertext, str):
        raise Refused("a sealed field of this result carries no ghsa_id and ciphertext")
    scheme = envelope.get("scheme")
    if scheme != sealed.SCHEME:
        raise Refused(f"this result was sealed with {scheme!r}, and this opens {sealed.SCHEME!r}")
    parsed = json.loads(sealed.unseal(ciphertext, private_key, identifier))
    if not isinstance(parsed, dict):
        raise Fault(f"the sealed fields of {identifier} opened to something other than an object")
    return parsed


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        private_key = keypair.parse_private(Path(arguments.key).read_text(encoding="utf-8"))
        document = json.loads(Path(arguments.result).read_text(encoding="utf-8"))
        whole = opened(document, private_key)
    except Refused as refusal:
        say(f"REFUSED: {refusal}")
        return REFUSED
    except (OSError, json.JSONDecodeError) as failure:
        say(f"FAULT: {failure}")
        return FAULT
    except Fault as fault:
        say(f"FAULT: {fault}")
        return FAULT
    sys.stdout.write(json.dumps(whole, indent=INDENT, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
