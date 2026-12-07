"""Finding a credential in text that is about to become public.

This repository is public, so a commit is a publication: a token in a message or
in a file is disclosed the moment the push lands, and rewriting the history
afterwards does not take it back. GitHub's own push protection scans a public
repository's pushes for the same shapes, but it answers after the push has been
attempted and names the shape rather than the line. This runs first, locally.

Two rules shape what is reported:

- **A finding never carries the secret.** The report names the kind and shows
  the prefix. Printing the whole value would copy it into a terminal, a CI log,
  and whatever is reading either.
- **There is no escape.** The mention check treats backticks as an author saying
  "this is code, not a handle", because that distinction is real. A credential
  in backticks is still a credential in a public commit, so there is nothing for
  an escape to mean here.

A prefix on its own is not a finding. GitHub gives its tokens these prefixes so
that scanners can find them, and this repository's own commits and docs discuss
the prefixes by name, so a finding needs the prefix followed by a secret-shaped
run of at least `Kind.minimum` characters.
"""

from __future__ import annotations

import string
from collections.abc import Iterator
from dataclasses import dataclass

from . import keyprefix
from .take import take_literal, take_until, take_while

SECRET_CHARACTERS = frozenset(string.ascii_letters + string.digits + "_")
BASE64URL_CHARACTERS = frozenset(string.ascii_letters + string.digits + "-_")
SHOWN_CHARACTERS = 4
PEM_OPENING = "-----BEGIN"
PEM_CLOSING = "PRIVATE KEY-----"
PEM_LABEL = frozenset(string.ascii_uppercase + " ")
URL_MARKER = "://"
URL_FORBIDDEN = frozenset(" \t\n/?#")


@dataclass(frozen=True)
class Kind:
    """A credential recognised by what it starts with and how long it runs."""

    name: str
    prefix: str
    minimum: int
    characters: frozenset[str] = SECRET_CHARACTERS
    """What the secret after the prefix is spelled with. Defaults to `SECRET_CHARACTERS`.

    A kind whose secret is base64url needs `BASE64URL_CHARACTERS`, which the
    default omits `-` from: adding that character to every kind would read
    `npm_install-some-package` in a commit message as a token.
    """


PREFIXED = (
    Kind("a GitHub personal access token", "ghp_", 20),
    Kind("a GitHub OAuth access token", "gho_", 20),
    Kind("a GitHub App user access token", "ghu_", 20),
    Kind("a GitHub App installation token", "ghs_", 20),
    Kind("a GitHub refresh token", "ghr_", 20),
    Kind("a GitHub fine-grained personal access token", "github_pat_", 20),
    Kind("an npm access token", "npm_", 20),
    Kind("an AWS access key identifier", "AKIA", 16),
    Kind("a remote control private key", keyprefix.PRIVATE, 64, BASE64URL_CHARACTERS),
)
"""The shapes a credential pasted into this repository would most likely have."""


@dataclass(frozen=True)
class Finding:
    """What was found, named rather than quoted."""

    kind: str
    shown: str


def findings(text: str) -> list[Finding]:
    """Every credential in `text`, each named and shown only by its opening."""
    found: list[Finding] = []
    rest = text
    while rest:
        taken = _take_any(rest)
        if taken is None:
            rest = rest[1:]
            continue
        finding, rest = taken
        found.append(finding)
    return found


def report(found: list[Finding]) -> str | None:
    """What to print for `found`, or nothing where there is nothing to print."""
    if not found:
        return None
    listed = "\n".join(f"    {finding.kind}, starting {finding.shown}" for finding in _unique(found))
    return f"""✖ Rejected: this would publish a credential.

{listed}

This repository is public, so a commit is a publication. A token in a message
or in a file is disclosed when the push lands, and rewriting the history
afterwards does not take it back.

Do this, in this order:

  1. Revoke the credential. Assume it is already compromised: it has been on a
     disk, in a shell's history, and in this hook's input.
  2. Take it out of the commit. Amend, or rebase, so that no commit holds it.
  3. Put the replacement where credentials go, which for this repository is the
     Actions secrets, read only by a capability workflow.

The value itself is not printed above, and there is no way to mark it as
intended. Backticks are an escape for a handle, which may be either code or a
person; a credential in backticks is still a credential in a public commit."""


def _unique(found: list[Finding]) -> Iterator[Finding]:
    """Each distinct finding once, in the order it was first met."""
    seen: set[tuple[str, str]] = set()
    for finding in found:
        key = (finding.kind, finding.shown)
        if key not in seen:
            seen.add(key)
            yield finding


def _take_any(text: str) -> tuple[Finding, str] | None:
    """The credential at the start of `text`, and the remainder after it."""
    for kind in PREFIXED:
        taken = _take_prefixed(text, kind)
        if taken is not None:
            return taken
    return _take_pem(text) or _take_url_credentials(text)


def _take_prefixed(text: str, kind: Kind) -> tuple[Finding, str] | None:
    """A credential of `kind`: its prefix, then a long enough secret-shaped run."""
    opening = take_literal(text, kind.prefix)
    if opening is None:
        return None
    _, rest = opening
    body = take_while(rest, kind.characters)
    if body is None or len(body[0]) < kind.minimum:
        return None
    return Finding(kind=kind.name, shown=f"{kind.prefix}{body[0][:SHOWN_CHARACTERS]}…"), body[1]


def _take_pem(text: str) -> tuple[Finding, str] | None:
    """A PEM private key header, whatever algorithm it names.

    Between the two halves a real header carries a label and nothing else, so
    only uppercase letters and spaces may sit there, and the span is taken up to
    the first closing half rather than consumed greedily, which would eat into
    it. Without the label test the two constants above matched each other, on
    their own two lines of this file.
    """
    opening = take_literal(text, PEM_OPENING)
    if opening is None:
        return None
    _, rest = opening
    closing = take_until(rest, PEM_CLOSING)
    if closing is None:
        return None
    label, remainder = closing
    if not label or any(character not in PEM_LABEL for character in label):
        return None
    _, after = take_literal(remainder, PEM_CLOSING) or ("", remainder)
    return Finding(kind="a private key", shown=f"{PEM_OPENING}…"), after


def _take_url_credentials(text: str) -> tuple[Finding, str] | None:
    """A password inside a URL, as a git remote carrying a token has.

    This is the shape an agent's own checkout has, so pasting a remote URL into
    a message publishes the token it was cloned with.
    """
    opening = take_literal(text, URL_MARKER)
    if opening is None:
        return None
    _, rest = opening
    authority = take_until(rest, "@")
    if authority is None:
        return None
    userinfo, remainder = authority
    if not userinfo or ":" not in userinfo or any(character in URL_FORBIDDEN for character in userinfo):
        return None
    user, _, _secret = userinfo.partition(":")
    return Finding(kind="a credential inside a URL", shown=f"{URL_MARKER}{user}:…"), remainder
