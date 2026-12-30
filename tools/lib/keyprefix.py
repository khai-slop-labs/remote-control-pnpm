"""The markers a key's text, or a sealed request, starts with.

They sit apart from the code that reads them because two modules need them and
only one of those may depend on a cryptography library. `lib/recipient.py` and
`lib/keypair.py` read and write these keys. `lib/secrets.py` only has to
recognise a private key in a line about to be published, and it is imported by
the git hooks, which run on a fresh clone before anything is installed.

The prefixes also keep the two kinds of key from being confused for each other:
`recipient.parse` accepts only `PUBLIC`, and `keypair.parse_private` only
`PRIVATE`, so a half pasted into the wrong field is refused by its first
character rather than used.
"""

from __future__ import annotations

PUBLIC = "rcpk1"
"""What a public recipient key starts with: the input a dispatch carries."""

PRIVATE = "RC-SECRET-KEY-1"
"""What a private key starts with: the half that never leaves the machine."""

SEALED = "rcsreq1"
"""What a sealed request's text starts with: an input encrypted to the control.

A dispatch input carrying this is ciphertext for the control's own key; one
without it is plaintext, which keeps every dispatcher who was not told about
sealing working unchanged.
"""
