"""What an advisory may say in a log that is not private.

A run's log and its artifacts are readable by whoever can read the repository
the run happened in. An advisory that is not published is embargoed: its summary
names the defect, and its affected products name the package and the versions,
which together are the thing the embargo exists to hold. Writing that into a
public run would disclose it, and no later edit of the log takes it back.

So the projection turns on two facts, and on nothing a dispatch can say:

- The control repository being private. Then the log is as closed as the
  advisory, and the record passes whole.
- The advisory being published. Then GitHub has already disclosed every field,
  and the record passes whole for that reason instead.

Any other advisory is cut to `OPEN_FIELDS`, which say that it exists and where
its page is, and say nothing about what it is.
"""

from __future__ import annotations

from collections.abc import Mapping

PUBLISHED = "published"

OPEN_FIELDS = ("ghsa_id", "state", "created_at", "updated_at", "html_url")
"""The fields an embargoed advisory may show in a log that anyone can read."""

REDACTED_NOTE = "redacted"
REDACTED_REASON = (
    "This advisory is not published and the control repository is not private, "
    "so only its identifier and its page are shown. Read it on GitHub, or make "
    "the control repository private."
)


def is_published(advisory: Mapping[str, object]) -> bool:
    """Whether GitHub has already disclosed this advisory."""
    return advisory.get("state") == PUBLISHED


def project(advisory: Mapping[str, object], *, control_is_private: bool) -> Mapping[str, object]:
    """The advisory as this run may report it."""
    if control_is_private or is_published(advisory):
        return advisory
    cut: dict[str, object] = {name: advisory[name] for name in OPEN_FIELDS if name in advisory}
    cut[REDACTED_NOTE] = REDACTED_REASON
    return cut


def was_redacted(reported: Mapping[str, object]) -> bool:
    """Whether `project` cut this record, so a caller can say so in its own words."""
    return REDACTED_NOTE in reported
