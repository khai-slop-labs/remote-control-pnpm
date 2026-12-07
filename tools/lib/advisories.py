"""The acts this remote control performs on a repository's security advisories.

Each is one capability, and each workflow under `.github/workflows` dispatches
exactly one of them. Three properties hold across all of them, and they are what
the remote control is for:

- **Nothing here publishes.** There is no method that sets an advisory's state
  to published, and `WRITABLE` does not hold `state`, so no payload can reach
  `PATCH` carrying one. Publishing is the one act that cannot be taken back, and
  it is left to a person in a browser.
- **An act that is already public is the only one allowed outward.** Requesting
  a CVE is refused unless the advisory is published, so it cannot disclose
  anything GitHub has not disclosed.
- **A write is refused on a published advisory.** Its text is what downstream
  scanners are reading, and correcting it is a person's act.

What the capability reports is cut by `lib/redaction.py`, which is a separate
concern: these methods decide what may be *done*, and that module decides what
may be *said* about it in the run's log.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .errors import Refused
from .github import Client
from .jsonread import as_mapping, as_sequence, optional_string
from .redaction import PUBLISHED, is_published, project

STATES = frozenset({"triage", "draft", "published", "closed"})
"""The states GitHub reports an advisory in. `triage` is a report nobody has acted on."""

ANY_STATE = "any"

WRITABLE = frozenset(
    {
        "summary",
        "description",
        "severity",
        "cvss_vector_string",
        "cwe_ids",
        "vulnerabilities",
        "credits",
        "collaborating_users",
        "collaborating_teams",
    }
)
"""The fields a write may carry. `state` is absent, and that absence is the rule."""

CLOSED = "closed"
PER_PAGE = 100
PAGE_LIMIT = 10


@dataclass(frozen=True)
class Capabilities:
    """One repository's advisories, reached with one token."""

    client: Client
    repository: str
    control_is_private: bool

    def list(self, state: str | None) -> Mapping[str, object]:
        """Every advisory, or every one in `state`."""
        if state is not None and state != ANY_STATE and state not in STATES:
            listed = ", ".join(sorted(STATES | {ANY_STATE}))
            raise Refused(f"{state!r} is not an advisory state; it is one of: {listed}")
        wanted = None if state in {None, ANY_STATE} else state
        found = _pages(self.client, self._path(), wanted)
        return {
            "repository": self.repository,
            "state": state or ANY_STATE,
            "count": len(found),
            "advisories": [self._report(as_mapping(one, "an advisory")) for one in found],
        }

    def get(self, ghsa: str) -> Mapping[str, object]:
        """One advisory, whole."""
        return self._report(self._fetch(ghsa))

    def create_draft(self, fields: Mapping[str, object]) -> Mapping[str, object]:
        """A new advisory, in draft. GitHub discloses nothing about a draft."""
        payload = _writable(fields)
        if "summary" not in payload:
            raise Refused("a draft needs a summary")
        answer = self.client.post(self._path(), payload, "a new draft advisory")
        return self._report(as_mapping(answer, "the new advisory"))

    def update(self, ghsa: str, fields: Mapping[str, object]) -> Mapping[str, object]:
        """Change the text of an advisory that is not published."""
        payload = _writable(fields)
        if not payload:
            raise Refused(f"nothing to change; a write carries one of: {', '.join(sorted(WRITABLE))}")
        self._require_unpublished(ghsa, "edited")
        answer = self.client.patch(self._path(ghsa), payload, ghsa)
        return self._report(as_mapping(answer, ghsa))

    def close(self, ghsa: str) -> Mapping[str, object]:
        """Close an advisory that is not published, which is how a report is declined."""
        self._require_unpublished(ghsa, "closed")
        answer = self.client.patch(self._path(ghsa), {"state": CLOSED}, ghsa)
        return self._report(as_mapping(answer, ghsa))

    def request_cve(self, ghsa: str) -> Mapping[str, object]:
        """Ask GitHub, as a CNA, for a CVE for an advisory it has already published."""
        advisory = self._fetch(ghsa)
        if not is_published(advisory):
            state = optional_string(advisory, "state") or "unknown"
            raise Refused(
                f"{ghsa} is {state}, and a CVE is requested only for a published advisory, "
                "so that the request discloses nothing GitHub has not"
            )
        existing = optional_string(advisory, "cve_id")
        if existing is not None:
            return {"ghsa_id": ghsa, "cve_id": existing, "requested": False, "note": "it already has one"}
        self.client.post(f"{self._path(ghsa)}/cve", {}, ghsa)
        return {"ghsa_id": ghsa, "requested": True, "note": "GitHub assigns the identifier out of band"}

    def _path(self, ghsa: str | None = None) -> str:
        base = f"/repos/{self.repository}/security-advisories"
        return base if ghsa is None else f"{base}/{ghsa}"

    def _fetch(self, ghsa: str) -> Mapping[str, object]:
        return as_mapping(self.client.get(self._path(ghsa), ghsa), ghsa)

    def _require_unpublished(self, ghsa: str, act: str) -> None:
        if is_published(self._fetch(ghsa)):
            raise Refused(
                f"{ghsa} is {PUBLISHED}, and a published advisory is what downstream scanners "
                f"are reading, so it is {act} by hand rather than from here"
            )

    def _report(self, advisory: Mapping[str, object]) -> Mapping[str, object]:
        return project(advisory, control_is_private=self.control_is_private)


def _pages(client: Client, path: str, state: str | None) -> list[object]:
    """Every advisory GitHub lists, following its pages.

    A module function rather than a method because `Capabilities.list` shadows
    the builtin inside the class body, and this returns one.

    The limit is there to end a loop GitHub's paging could not, not to cap a
    repository's advisories: a run that hit it would report fewer than exist and
    say nothing about it, so hitting it is a refusal.
    """
    collected: list[object] = []
    for page in range(1, PAGE_LIMIT + 1):
        query = f"?per_page={PER_PAGE}&page={page}" + (f"&state={state}" if state else "")
        batch = as_sequence(client.get(f"{path}{query}", "the advisories"), "the advisories")
        collected.extend(batch)
        if len(batch) < PER_PAGE:
            return collected
    raise Refused(f"more than {PAGE_LIMIT * PER_PAGE} advisories; narrow the request by state")


def _writable(fields: Mapping[str, object]) -> Mapping[str, object]:
    """`fields` if every key is one a write may carry, and a refusal otherwise."""
    refused: Sequence[str] = sorted(set(fields) - WRITABLE)
    if "state" in refused:
        raise Refused(
            "a write may not carry state. Publishing, and closing by a state of its own, "
            "are not acts this remote control performs"
        )
    if refused:
        raise Refused(f"these fields are not written from here: {', '.join(refused)}")
    return dict(fields)
