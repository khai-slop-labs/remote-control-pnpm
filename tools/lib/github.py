"""The GitHub REST calls the capabilities are built from.

The transport is a parameter so the capabilities can be tested against answers
written by hand. Nothing here reaches the network unless `urllib_transport` is
the transport given, which only `tools/advisory.py` does.

A status becomes one of the two errors by whose fault it is, per `lib/errors.py`:
a request GitHub understood and declined is `Refused`, and a token or an outage
is `Fault`. The split matters to a caller that cannot see the run: a refusal
tells it to ask for something else, and a fault tells it to stop asking.

An answer carries its headers because one of them says what the token is, per
`lib/token.py`. A token holding a scope no capability uses is refused on the
first answer that reports it, which is after that one request and before any
further one.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from .console import say
from .errors import Fault, Refused
from .headers import header_value
from .link import next_cursor
from .token import Token, require_accepted

API = "https://api.github.com"
VERSION = "2022-11-28"
AGENT = "remote-control-pnpm"
TIMEOUT_SECONDS = 30
NO_CONTENT = 204
REDACTED = "<redacted>"
LINK_HEADER = "Link"


@dataclass(frozen=True)
class Answer:
    """What one request came back as."""

    status: int
    body: bytes
    headers: Mapping[str, str]


@dataclass(frozen=True)
class Page:
    """One answer of a listing, and where the listing continues.

    `after` is the cursor of the page following this one, and is absent on the
    last page. A caller puts it back into the next request rather than following
    a URL GitHub named, so no answer can redirect a capability's requests.
    """

    items: object
    after: str | None


class Transport(Protocol):
    """Sending one request and handing back what came back."""

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Answer:
        """The answer to one request. A transport never raises for a status."""
        ...


def urllib_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Answer:
    """The one call this repository makes to the network."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as answer:
            return Answer(status=int(answer.status), body=answer.read(), headers=dict(answer.headers))
    except urllib.error.HTTPError as failure:
        return Answer(status=int(failure.code), body=failure.read(), headers=dict(failure.headers))
    except urllib.error.URLError as failure:
        raise Fault(f"{method} {url} did not complete: {failure.reason}") from failure


@dataclass(frozen=True)
class Client:
    """A token, and where to send it."""

    token: str
    transport: Transport
    host: str = API
    seen: list[Token] = field(default_factory=list, compare=False, repr=False)
    """What each answer so far reported the token to be, for a run to report in turn."""

    def get(self, path: str, what: str) -> object:
        return self._send("GET", path, None, what)

    def page(self, path: str, what: str) -> Page:
        """One answer of a cursor-paged listing, with the cursor that follows it."""
        items, headers = self._exchange("GET", path, None, what)
        return Page(items=items, after=next_cursor(header_value(headers, LINK_HEADER)))

    def post(self, path: str, payload: Mapping[str, object], what: str, *, confidential: bool = False) -> object:
        return self._send("POST", path, payload, what, confidential=confidential)

    def patch(self, path: str, payload: Mapping[str, object], what: str, *, confidential: bool = False) -> object:
        return self._send("PATCH", path, payload, what, confidential=confidential)

    def _send(
        self,
        method: str,
        path: str,
        payload: Mapping[str, object] | None,
        what: str,
        *,
        confidential: bool = False,
    ) -> object:
        return self._exchange(method, path, payload, what, confidential=confidential)[0]

    def _exchange(
        self,
        method: str,
        path: str,
        payload: Mapping[str, object] | None,
        what: str,
        *,
        confidential: bool = False,
    ) -> tuple[object, Mapping[str, str]]:
        """What GitHub answered, and the headers it answered with."""
        body = json.dumps(payload).encode() if payload is not None else None
        # The path is echoed and the token is not. A capability's narration is
        # read by whoever dispatched it, and on a public control repository that
        # is everyone.
        say(f"+ {method} {path}")
        answer = self.transport(method, f"{self.host}{path}", self._headers(body is not None), body)
        # Only an answer GitHub gave is asked what the token is. A status that
        # failed is diagnosed by the status, which says more than a scope would.
        if 200 <= answer.status < 300:
            self.seen.append(require_accepted(answer.headers))
        return _read(answer.status, answer.body, method, path, what, confidential), answer.headers

    def _headers(self, sending: bool) -> Mapping[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": VERSION,
            "User-Agent": AGENT,
        }
        if sending:
            headers["Content-Type"] = "application/json"
        return headers


def _read(status: int, answer: bytes, method: str, path: str, what: str, confidential: bool = False) -> object:
    """The parsed body of an answer, or the error its status calls for.

    `confidential` says the request carried text that was sealed to this control
    rather than typed in the clear. GitHub's own words for a declined request are
    then not repeated: a validation message can quote the value it declined, and
    repeating it here would publish, in a log everyone reads, the one thing the
    sealing was for. The status still says what happened, and the length still
    says GitHub answered with something.
    """
    if status == NO_CONTENT or not answer:
        return None
    if 200 <= status < 300:
        return _parse(answer, f"{method} {path}")
    detail = _withheld(answer) if confidential else _message(answer)
    if status in {401, 403}:
        raise Fault(f"the token was refused for {method} {path}: {detail}")
    if status == 404:
        raise Refused(
            f"{what} is not there, or the token cannot see it. A token that reads only "
            "public resources answers this for everything else, which is a fine-grained "
            "token awaiting an organization owner's approval, and a classic token in an "
            "organization that restricts them"
        )
    if status == 422:
        raise Refused(f"GitHub declined the request for {what}: {detail}")
    raise Fault(f"{method} {path} answered {status}: {detail}")


def _withheld(answer: bytes) -> str:
    """What is said of an answer to a sealed request instead of what it said.

    GitHub's wording is withheld whole rather than searched for the plaintext.
    A scan would have to match text GitHub may have re-encoded, truncated or
    normalised, and a scrubber that usually works is worse than none: it reads
    as a guarantee.
    """
    return f"{len(answer)} bytes, not shown because the request was sealed"


def _parse(answer: bytes, what: str) -> object:
    try:
        return json.loads(answer)
    except json.JSONDecodeError as failure:
        raise Fault(f"{what} answered with something that is not JSON: {failure}") from failure


def _message(answer: bytes) -> str:
    """What GitHub said went wrong, or the raw body where it said nothing.

    A body that is not the documented error shape is reported as its length
    rather than its text, because an error body from an unexpected source is
    the one place an answer could carry something the log should not hold.
    """
    try:
        parsed = json.loads(answer)
    except json.JSONDecodeError:
        return f"{len(answer)} bytes that are not JSON"
    if isinstance(parsed, dict):
        message = parsed.get("message")
        if isinstance(message, str):
            return message
    return f"{len(answer)} bytes in an unexpected shape"
