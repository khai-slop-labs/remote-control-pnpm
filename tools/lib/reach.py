"""Whether a listing proved the token could see what it was asked for.

Either kind of token can be left reading only public resources, and GitHub says
so of both. A fine-grained token whose resource owner is an organization waits
for an owner to approve it: "Your token will only be able to read public
resources until it is approved." A classic token in an organization that
restricts them keeps the same reach: "Regardless of the chosen policy, Personal
access tokens will have access to public resources within the organization." A
public repository's published advisories are a public resource. So such a
token's listing answers 200, carries the published advisories and nothing else,
and the run exits zero reporting an empty queue.

Nothing in that answer separates it from a repository that genuinely has no open
reports. Both are 200, both carry only published advisories, and every `state`
filter answers 200 with an empty body either way, which was measured rather than
assumed. An under-permissioned token and a token for the wrong account land in
the same place.

So this module does not claim to tell those apart, because no request does. It
names which listings *would* carry an advisory GitHub does not disclose, and
reports whether one did. A listing that carries one has proved the token's
reach. A listing that carries none has proved nothing, and saying so is the
whole point: an agent that reads `count: 0` as "no reports to triage" has been
misled by a token nobody told it was pending, and a missed report is the one
outcome this remote control exists to prevent.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .states import ANY_STATE, PUBLISHED

PROVING_STATES = frozenset({ANY_STATE, "triage", "draft", "closed"})
"""The requested states whose listing should carry an advisory that is not public.

A listing of published advisories proves nothing about the rest and is not asked
to: it is the one state GitHub discloses to anybody.
"""

UNPROVEN_REASON = (
    "This listing carried no advisory outside the published state, which is what "
    "a repository with no open reports and a token that cannot see them both "
    "look like. A token reading only public resources lists a public repository's "
    "published advisories and nothing else, which is what a fine-grained token "
    "awaiting an organization owner's approval reads, and what a classic token "
    "reads in an organization that restricts them. Open the advisory page in a "
    "browser: if it shows reports this listing does not, the token is the "
    "problem, whether it is pending, restricted, scoped to the wrong account, or "
    "missing the advisories permission. The token's kind is reported beside this: "
    "one reported as classic named a scope, so it is not a token awaiting approval."
)

PROVEN_REASON = "This listing carried an advisory GitHub does not disclose, so the token can see them."


@dataclass(frozen=True)
class Reach:
    """What a listing established about the token that made it."""

    demanded: bool
    """Whether the requested state is one that should carry a non-public advisory."""

    proven: bool
    """Whether it did."""

    def report(self) -> Mapping[str, object]:
        """The record a run writes, which names no advisory.

        It says whether the listing as a whole carried something GitHub does not
        disclose, which is what separates a token that cannot see embargoed
        advisories from a repository that has none. A reader learns that one of
        the records is unpublished, not which one, because every record's own
        state is sealed.
        """
        if not self.demanded:
            return {"proven": False, "demanded": False}
        return {
            "proven": self.proven,
            "demanded": True,
            "reason": PROVEN_REASON if self.proven else UNPROVEN_REASON,
        }

    @property
    def is_unproven(self) -> bool:
        """Whether proof was asked of this listing and not obtained."""
        return self.demanded and not self.proven


def assess(state: str, advisories: Sequence[Mapping[str, object]]) -> Reach:
    """What `advisories` proved about the token, given the state that was asked for."""
    return Reach(demanded=state in PROVING_STATES, proven=_holds_unpublished(advisories))


def _holds_unpublished(advisories: Sequence[Mapping[str, object]]) -> bool:
    return any(advisory.get("state") != PUBLISHED for advisory in advisories)


REPORT_KEY = "reach"
"""Where `Capabilities.list` puts a `Reach.report()` in the record it returns."""


def unproven_reason(reported: Mapping[str, object]) -> str | None:
    """Why this result proved nothing about the token, or nothing if it proved something.

    A record without the key is a capability that reports no listing, so there
    was no proof to ask of it.
    """
    record = reported.get(REPORT_KEY)
    if not isinstance(record, Mapping) or not record.get("demanded") or record.get("proven"):
        return None
    reason = record.get("reason")
    return reason if isinstance(reason, str) else UNPROVEN_REASON
