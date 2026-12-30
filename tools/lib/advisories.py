"""The acts this remote control performs on a repository's security advisories.

Each is one capability, and each workflow under `.github/workflows` dispatches
exactly one of them. Three properties hold across all of them, and they are what
the remote control is for:

- **Publishing sets the state itself, and no write carries one.** `WRITABLE`
  does not hold `state`, so no payload can reach `PATCH` carrying one.
  Publishing and closing each set it from a method of their own, and publishing
  asks for the identifier twice, because it is the one act here that cannot be
  taken back.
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

from cryptography.hazmat.primitives import hpke

from . import reach
from .errors import Fault, Refused
from .github import Client
from .jsonread import as_mapping, as_sequence, optional_string
from .link import CURSOR
from .redaction import is_published, project
from .states import ANY_STATE, CLOSED, PUBLISHED, STATES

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

PER_PAGE = 100
PAGE_LIMIT = 10

UNANSWERED = "unanswered"
"""The kind reported where no answer reached this run, which a listing always does."""


@dataclass(frozen=True)
class Capabilities:
    """One repository's advisories, reached with one token."""

    client: Client
    repository: str
    control_is_private: bool
    recipient: hpke.MLKEM768X25519PublicKey | None = None
    """The key an embargoed result is sealed to, where a dispatch named one."""

    def list(self, state: str | None) -> Mapping[str, object]:
        """Every advisory, or every one in `state`."""
        if state is not None and state != ANY_STATE and state not in STATES:
            listed = ", ".join(sorted(STATES | {ANY_STATE}))
            raise Refused(f"{state!r} is not an advisory state; it is one of: {listed}")
        asked = state or ANY_STATE
        wanted = None if asked == ANY_STATE else asked
        found = [as_mapping(one, "an advisory") for one in _pages(self.client, self._path(), wanted)]
        return {
            "repository": self.repository,
            "state": asked,
            "count": len(found),
            "token": self._token_report(),
            reach.REPORT_KEY: reach.assess(asked, found).report(),
            "advisories": [self._report(one) for one in found],
        }

    def get(self, ghsa: str) -> Mapping[str, object]:
        """One advisory, whole."""
        return self._report(self._fetch(ghsa))

    def create_draft(self, fields: Mapping[str, object], *, confidential: bool = False) -> Mapping[str, object]:
        """A new advisory, in draft. GitHub discloses nothing about a draft.

        `confidential` says the fields arrived sealed to this control rather than
        in the clear, which decides whether GitHub's words for a declined request
        may be repeated into the log. A draft's summary names the defect, so a
        validation message quoting it would publish what the sealing was for.
        """
        payload = _writable(fields)
        if "summary" not in payload:
            raise Refused("a draft needs a summary")
        answer = self.client.post(self._path(), payload, "a new draft advisory", confidential=confidential)
        return self._report(as_mapping(answer, "the new advisory"))

    def update(self, ghsa: str, fields: Mapping[str, object], *, confidential: bool = False) -> Mapping[str, object]:
        """Change the text of an advisory that is not published.

        `confidential` carries the same meaning it does for a draft: the fields
        were sealed, so GitHub's wording for a refusal of them is withheld.
        """
        payload = _writable(fields)
        if not payload:
            raise Refused(f"nothing to change; a write carries one of: {', '.join(sorted(WRITABLE))}")
        self._require_unpublished(ghsa, "edited")
        answer = self.client.patch(self._path(ghsa), payload, ghsa, confidential=confidential)
        return self._report(as_mapping(answer, ghsa))

    def publish(self, ghsa: str, *, confirmed: str) -> Mapping[str, object]:
        """Publish an advisory, which discloses it to everybody.

        The identifier is given twice and the two have to match. This is the
        one act here that cannot be taken back, and one field holding a
        mistyped or mispasted identifier publishes whichever advisory that
        identifier names, so the second field is what makes the target
        deliberate rather than whatever was in the first.

        A closed advisory is refused. Closing declined the report, and
        publishing it from here would reverse that decision somewhere other
        than where it was taken.

        An advisory GitHub has already published is reported rather than
        patched, because the state the dispatch asked for is the state it is
        already in. Either way the result says under `published` whether this
        run was the one that published it.
        """
        if confirmed != ghsa:
            raise Refused(
                f"the confirmation reads {confirmed!r} and the advisory is {ghsa!r}; "
                "publishing asks for the identifier twice because it cannot be taken back"
            )
        advisory = self._fetch(ghsa)
        if is_published(advisory):
            return {**self._report(advisory), "published": False, "note": "GitHub has already published it"}
        if optional_string(advisory, "state") == CLOSED:
            raise Refused(
                f"{ghsa} is {CLOSED}, and closing declined the report, so publishing it "
                "is a decision taken where it was closed rather than from here"
            )
        answer = self.client.patch(self._path(ghsa), {"state": PUBLISHED}, ghsa)
        return {**self._report(as_mapping(answer, ghsa)), "published": True}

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

    def create_fork(self, ghsa: str) -> Mapping[str, object]:
        """Start the advisory's temporary private fork, or report the one it has.

        The fork is where a fix is written before the advisory is published. It
        is private to the advisory's collaborators, so starting one discloses
        nothing, which is what makes it the one creation this remote control
        performs on a report somebody else filed.

        The advisory is read first because GitHub documents no answer for a
        second request: the statuses listed for the endpoint are 400, 403, 404
        and 422, and none of them is named for a fork that already exists. An
        advisory's own `private_fork` is the documented way to find out, so that
        is what is asked rather than a status nobody has written down.
        """
        advisory = self._fetch(ghsa)
        existing = _existing_fork(advisory)
        if existing is not None:
            return _fork_report(ghsa, existing, started=False)
        answer = self.client.post(f"{self._path(ghsa)}/forks", {}, f"a temporary private fork of {ghsa}")
        if not isinstance(answer, dict):
            return {
                "ghsa_id": ghsa,
                "started": True,
                "note": (
                    "GitHub answered without a repository. Forking is asynchronous and can take "
                    "up to five minutes, so read the advisory again for its private fork."
                ),
            }
        return _fork_report(ghsa, answer, started=True)

    def create_comment(self, ghsa: str, body: str, *, confidential: bool = False) -> Mapping[str, object]:
        """Comment on an advisory, which is how a report is answered.

        A comment on an unpublished advisory is internal. GitHub serves those
        only to callers with write access to the advisory and hands a read-only
        caller an empty list, so commenting discloses nothing that GitHub
        discloses anyway. That is what separates it from publishing, and why it
        asks for no second identifier.

        What the dispatch discloses is the other half, and it runs the other
        way. A run's `env:` block is echoed into a log this repository serves to
        anybody, so a body dispatched in the clear is public from the moment it
        is sent, whatever state the advisory is in. A body sealed to this
        control's key is not: the log holds its ciphertext. The input's own
        description says which it is, because that is where a dispatcher reads
        it.

        A published advisory is not refused. A write is, because a published
        advisory's text is what downstream scanners read, and a comment is not
        that text.
        """
        if not body.strip():
            raise Refused("a comment needs a body")
        answer = self.client.post(
            f"{self._path(ghsa)}/comments", {"body": body}, f"a comment on {ghsa}", confidential=confidential
        )
        return _comment_report(ghsa, answer)

    def _token_report(self) -> Mapping[str, object]:
        """What the answers to this listing reported the token to be.

        A reader deciding what an unproven listing means needs this: a classic
        token is never awaiting approval, and a fine-grained one is never
        refused by a policy on classic tokens, so the kind rules one cause out.
        """
        seen = self.client.seen
        return seen[-1].report() if seen else {"kind": UNANSWERED}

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
        return project(
            advisory,
            control_is_private=self.control_is_private,
            recipient=self.recipient,
        )


COMMENT_FIELDS = ("id", "html_url", "created_at")
"""What a caller needs of a comment it has just written, and nothing further.

The body is absent on purpose. Whoever dispatched the comment wrote it and
holds it already, so writing it back into a public log would disclose it a
second time for no gain. The identifier is here because editing a comment is
addressed by it, and GitHub offers no other way to find it.
"""


def _comment_report(ghsa: str, answer: object) -> Mapping[str, object]:
    """A comment as a run may report it.

    `created` is true in both shapes, because the comment exists in both and
    there is no DELETE for one: GitHub's API creates and edits a comment and
    never removes it. A report that read as a failure would invite a second
    dispatch, and the advisory would then carry two comments with no way to take
    either back.
    """
    reported: dict[str, object] = {"ghsa_id": ghsa, "created": True}
    if not isinstance(answer, dict):
        reported["note"] = (
            "GitHub answered without a comment record. The comment was created, and the API "
            "has no way to delete one, so read the advisory rather than dispatching again."
        )
        return reported
    reported.update({name: answer[name] for name in COMMENT_FIELDS if name in answer})
    return reported


FORK_FIELDS = ("full_name", "html_url", "clone_url", "private", "default_branch")
"""What a caller needs of a temporary private fork, and nothing further."""


def _existing_fork(advisory: Mapping[str, object]) -> Mapping[str, object] | None:
    """The advisory's temporary private fork, where it has one.

    GitHub's schema marks `private_fork` required and documents no value for an
    advisory without one, so absent, null, and an object carrying no name are
    each read as no fork rather than one of the three being assumed.
    """
    fork = advisory.get("private_fork")
    if not isinstance(fork, dict) or not isinstance(fork.get("full_name"), str):
        return None
    return fork


def _fork_report(ghsa: str, fork: Mapping[str, object], *, started: bool) -> Mapping[str, object]:
    """A temporary private fork as a run may report it.

    A fork that says it is not private is a fault rather than a result. The
    whole reason this capability is safe to dispatch is that what it creates is
    closed, and reporting the location of an open one would be the disclosure
    the rest of this module exists to prevent.
    """
    if fork.get("private") is False:
        raise Fault(f"GitHub reported a temporary fork of {ghsa} that is not private; nothing is reported about it")
    reported: dict[str, object] = {"ghsa_id": ghsa, "started": started}
    reported.update({name: fork[name] for name in FORK_FIELDS if name in fork})
    if not started:
        reported["note"] = "it already had one"
    return reported


def _pages(client: Client, path: str, state: str | None) -> list[object]:
    """Every advisory GitHub lists, following the cursor it hands back.

    A module function rather than a method because `Capabilities.list` shadows
    the builtin inside the class body, and this returns one.

    The endpoint pages by cursor. A `page` number on it was answered with the
    first page again, so a loop that counted pages re-read one page until it ran
    out of numbers and called a repository with 37 advisories too large to list.
    A page's own length decides nothing here either: the last page of a listing
    whose count divides by `PER_PAGE` is full, and only the absent cursor says
    it is the last.

    The limit is there to end a loop GitHub's paging could not, not to cap a
    repository's advisories: a run that hit it would report fewer than exist and
    say nothing about it, so hitting it is a refusal.
    """
    collected: list[object] = []
    cursor: str | None = None
    followed: set[str] = set()
    for _ in range(PAGE_LIMIT):
        page = client.page(f"{path}{_query(state, cursor)}", "the advisories")
        collected.extend(as_sequence(page.items, "the advisories"))
        if page.after is None:
            return collected
        if page.after in followed:
            raise Fault("GitHub's paging named a cursor it had already named")
        followed.add(page.after)
        cursor = page.after
    raise Refused(f"more than {PAGE_LIMIT * PER_PAGE} advisories; narrow the request by state")


def _query(state: str | None, cursor: str | None) -> str:
    """The query for one page of a listing, carrying the cursor when there is one."""
    asked = [f"per_page={PER_PAGE}"]
    if state:
        asked.append(f"state={state}")
    if cursor:
        asked.append(f"{CURSOR}={cursor}")
    return f"?{'&'.join(asked)}"


def _writable(fields: Mapping[str, object]) -> Mapping[str, object]:
    """`fields` if every key is one a write may carry, and a refusal otherwise."""
    refused: Sequence[str] = sorted(set(fields) - WRITABLE)
    if "state" in refused:
        raise Refused(
            "a write may not carry state. Publishing and closing each set it from a "
            "capability of their own, so a field naming one would be a second route in"
        )
    if refused:
        raise Refused(f"these fields are not written from here: {', '.join(refused)}")
    return dict(fields)
