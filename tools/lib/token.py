"""What the token in the secret turned out to be, read from GitHub's own answer.

GitHub reports a personal access token (classic)'s scopes in `X-OAuth-Scopes` on
every answer, so the first request of a run establishes how far such a token
reaches. An answer naming no scope is reported as unscoped rather than as a kind
of token, because three things send one: a fine-grained token, a GitHub App's
installation token, and a classic token created with nothing ticked. What they
have in common is the part worth reporting, which is that nothing here can tell
from the answer how far the token reaches.

This cannot narrow a token, and nothing in this repository can. A classic
token's scopes are chosen when it is created and are not per-repository, so one
carrying `repo` can write to every repository its owner can reach however
carefully this program behaves. What the check catches is the mistake that is
actually likely, which is a token created with more ticked than the capability
needs: refusing it at the first answer keeps a token nobody meant to make that
wide from being carried through a run and reported as though it had been fine.

What a run reports is the kind and whether it is wide, never the granted set.
This repository is public, and a result enumerating a secret's scopes would
publish what a stolen copy is worth.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .errors import Refused
from .headers import header_value

SCOPES_HEADER = "x-oauth-scopes"
"""Lowercased, because a transport written for a test need not match GitHub's case."""

CLASSIC = "classic"
"""A token whose answer named at least one scope, which only a classic one does."""

UNSCOPED = "unscoped"
"""A token whose answer named none, which says nothing about how far it reaches."""

WIDE = "repo"
"""The scope GitHub's advisory endpoints name beside the advisory-only ones.

Its own description is "full access to public and private repositories", which
is every repository the token's owner can reach, so a token holding it is
reported as wide.
"""

IMPLIED_BY_WIDE = frozenset(
    {
        "repo:status",
        "repo_deployment",
        "public_repo",
        "repo:invite",
        "security_events",
    }
)
"""What GitHub documents `repo` as containing.

A token created by ticking `repo` alone can answer with its children listed
beside it, so these are accepted rather than counted as excess. Refusing them
would refuse the token the instructions ask for.
"""

ADVISORY_SCOPES = frozenset({"repository_advisories:read", "repository_advisories:write"})
"""The scopes GitHub's advisory endpoints name that reach nothing else.

A classic token holding one of these and nothing further is as narrow as a
fine-grained token, and needs no organization owner's approval. GitHub's scopes
page does not define them, so whether they can be ticked at all is answered by
the token creation page rather than from here.
"""

ACCEPTED = ADVISORY_SCOPES | IMPLIED_BY_WIDE | {WIDE}
"""Every scope a run tolerates. Anything else is a refusal, named in full."""


@dataclass(frozen=True)
class Token:
    """The kind of token that made a request, and what it is allowed to reach."""

    kind: str
    scopes: frozenset[str]

    @property
    def is_wide(self) -> bool:
        """Whether its reach is every repository its owner has, rather than advisories."""
        return WIDE in self.scopes

    @property
    def excess(self) -> frozenset[str]:
        """The scopes it holds that no capability here calls for."""
        return frozenset(self.scopes - ACCEPTED)

    def report(self) -> Mapping[str, object]:
        """The record a run writes, which names no scope it was granted."""
        return {"kind": self.kind, "wide": self.is_wide}


def classify(headers: Mapping[str, str]) -> Token:
    """The token that made the answer these headers came with."""
    reported = header_value(headers, SCOPES_HEADER) or ""
    scopes = frozenset(part.strip() for part in reported.split(",") if part.strip())
    return Token(kind=CLASSIC if scopes else UNSCOPED, scopes=scopes)


def require_accepted(headers: Mapping[str, str]) -> Token:
    """The token, or a refusal naming the scopes it holds and should not."""
    token = classify(headers)
    excess = token.excess
    if excess:
        raise Refused(
            f"the token carries {', '.join(sorted(excess))}, which no capability here uses. "
            "A classic token's scopes are not per-repository, so each one reaches every "
            "repository its owner can. Untick them, or create a token carrying only "
            f"{' or '.join(sorted(ADVISORY_SCOPES))}"
        )
    return token


def _header(headers: Mapping[str, str], wanted: str) -> str | None:
    """One header's value, found without regard to the case its sender used."""
    for name, value in headers.items():
        if name.lower() == wanted:
            return value
    return None
