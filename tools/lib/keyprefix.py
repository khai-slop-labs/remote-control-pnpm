"""The two markers a recipient key's text starts with.

They sit apart from the code that reads them because two modules need them and
only one of those may depend on a cryptography library. `lib/recipient.py` and
`lib/keypair.py` read and write these keys. `lib/secrets.py` only has to
recognise a private key in a line about to be published, and it is imported by
the git hooks, which run on a fresh clone before anything is installed.
"""

from __future__ import annotations

PUBLIC = "rcpk1"
"""What a public recipient key starts with: the input a dispatch carries."""

PRIVATE = "RC-SECRET-KEY-1"
"""What a private key starts with: the half that never leaves the machine."""
