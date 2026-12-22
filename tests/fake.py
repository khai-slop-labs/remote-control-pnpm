"""A transport that answers from a script, so the capabilities test without a network."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field

from lib.github import Answer


@dataclass
class Call:
    """One request the capabilities made."""

    method: str
    url: str
    headers: Mapping[str, str]
    body: object


@dataclass
class Transport:
    """Answers keyed by `METHOD /path`, and a record of what was asked.

    An unscripted request answers 500 rather than raising, because a transport
    never raises for a status and a capability that asked for something the
    test did not expect should fail as the fault it is.

    Every answer carries `reports`, so that a test which says nothing about the
    token gets the headers of one whose scopes are not reported at all. That is
    a fine-grained token, which is what `lib/token.py` accepts without asking
    anything further, so a test about something else is not about the token too.
    """

    answers: dict[str, tuple[int, object]]
    calls: list[Call] = field(default_factory=list)
    reports: Mapping[str, str] = field(default_factory=dict)
    """The headers every answer carries, for a test about what the token is."""

    links: Mapping[str, str] = field(default_factory=dict)
    """A `Link` header per `METHOD /path`, for a test about a listing's pages."""

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Answer:
        sent = json.loads(body) if body else None
        self.calls.append(Call(method=method, url=url, headers=headers, body=sent))
        path = url.split("api.github.com", 1)[-1]
        status, payload = self.answers.get(f"{method} {path}", (500, {"message": f"unscripted: {method} {path}"}))
        headers = dict(self.reports)
        link = self.links.get(f"{method} {path}")
        if link is not None:
            headers["Link"] = link
        return Answer(status=status, body=json.dumps(payload).encode(), headers=headers)

    def paths(self) -> list[str]:
        """`METHOD /path` for every call, in order."""
        return [f"{call.method} {call.url.split('api.github.com', 1)[-1]}" for call in self.calls]


def advisory(ghsa: str, state: str, **extra: object) -> dict[str, object]:
    """An advisory record of the shape GitHub returns, with only what a test reads."""
    return {
        "ghsa_id": ghsa,
        "state": state,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-02T00:00:00Z",
        "html_url": f"https://github.com/pnpm/pnpm/security/advisories/{ghsa}",
        "summary": "A crafted manifest reaches the installer",
        **extra,
    }
