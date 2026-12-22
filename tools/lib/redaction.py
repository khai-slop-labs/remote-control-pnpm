"""What an advisory may say in a log that is not private.

A run's log and its artifacts are readable by whoever can read the repository
the run happened in. An advisory that is not published is embargoed: its summary
names the defect, and its affected products name the package and the versions,
which together are the thing the embargo exists to hold. Writing that into a
public run would disclose it, and no later edit of the log takes it back.

So the projection turns on these facts, and on nothing a dispatch can say
except the key it names:

- The control repository being private. Then the log is as closed as the
  advisory, and the record passes whole.
- The advisory being published. Then GitHub has already disclosed every field,
  and the record passes whole for that reason instead.
- A recipient key having been dispatched. Then the embargoed fields are sealed
  to it, as one base64url string beside the fields that were never private.
  Whoever holds the matching private key reads them with `tools/decrypt.py`, and
  the log holds ciphertext for everyone else.

An advisory that is none of those is cut to `OPEN_FIELDS`, which name it and
say nothing else about it. Its state is sealed with the rest, so a reader of the
log cannot tell an advisory still in triage from one that was closed without
ever being published, which is a fact GitHub discloses nowhere else.

What stays in clear is the identifier and the names of the fields that were
sealed. The identifier is not public either: GitHub mints it when a report is
filed and the page 404s for anyone without access. It is kept in clear because a
caller addresses a follow-up dispatch with it, and because a run whose result
will not open cannot be diagnosed without knowing which advisory it was for. The
field names are the same for every advisory GitHub serves, and they separate a
field that was sealed from one the advisory never carried.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from cryptography.hazmat.primitives import hpke

from . import sealed
from .errors import Fault
from .states import PUBLISHED

OPEN_FIELDS = ("ghsa_id",)
"""The fields an embargoed advisory may show in a log that anyone can read."""

SEALED_NOTE = "sealed"
REDACTED_NOTE = "redacted"
REDACTED_REASON = (
    "This advisory is not published and the control repository is not private, "
    "so only its identifier is shown. Dispatch a recipient key to receive the "
    "rest encrypted, read it on GitHub, or make the control repository private."
)


def is_published(advisory: Mapping[str, object]) -> bool:
    """Whether GitHub has already disclosed this advisory."""
    return advisory.get("state") == PUBLISHED


def project(
    advisory: Mapping[str, object],
    *,
    control_is_private: bool,
    recipient: hpke.MLKEM768X25519PublicKey | None = None,
) -> Mapping[str, object]:
    """The advisory as this run may report it."""
    if control_is_private or is_published(advisory):
        return advisory
    cut: dict[str, object] = {name: advisory[name] for name in OPEN_FIELDS if name in advisory}
    embargoed = {name: value for name, value in advisory.items() if name not in OPEN_FIELDS}
    if recipient is None or not embargoed:
        cut[REDACTED_NOTE] = REDACTED_REASON
        return cut
    cut[SEALED_NOTE] = _seal(embargoed, advisory, recipient)
    return cut


def was_redacted(reported: Mapping[str, object]) -> bool:
    """Whether `project` cut this record, so a caller can say so in its own words."""
    return REDACTED_NOTE in reported


def was_sealed(reported: Mapping[str, object]) -> bool:
    """Whether `project` encrypted this record's embargoed fields."""
    return SEALED_NOTE in reported


def _seal(
    embargoed: Mapping[str, object],
    advisory: Mapping[str, object],
    recipient: hpke.MLKEM768X25519PublicKey,
) -> Mapping[str, object]:
    """The embargoed fields as the one object a reader decrypts.

    The advisory's identifier is what the ciphertext is bound to, so an advisory
    served without one cannot be sealed. That is a shape GitHub does not
    document, and sealing to an unbound label instead would let a ciphertext be
    moved between advisories undetected.
    """
    identifier = advisory.get("ghsa_id")
    if not isinstance(identifier, str) or not identifier:
        raise Fault("GitHub served an advisory with no ghsa_id, which nothing here can seal to")
    plaintext = json.dumps(embargoed, sort_keys=True).encode()
    return {
        "scheme": sealed.SCHEME,
        "ghsa_id": identifier,
        "fields": sorted(embargoed),
        "ciphertext": sealed.seal(plaintext, recipient, identifier),
    }
