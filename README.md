# remote-control-pnpm

A remote control an AI agent uses to work on [pnpm](https://github.com/pnpm/pnpm)'s
security advisories, without ever holding the token that can.

The agent dispatches a workflow here. The workflow holds the token, performs one
narrow act with it, and reports the result. Nothing the agent sends is a token,
and nothing it receives is one.

## Why it exists

An agent triaging advisory reports needs to read them, and the token in an
agent's own container cannot. A GitHub App installation token sees a repository's
**published** advisories and answers `403` for every draft and every unreviewed
report, which is the whole queue being triaged.

The obvious fix makes a worse problem. A token with `repository_advisories`
write can `PATCH` an advisory's state, and one of the states is `published`.
Publishing is the one act on an advisory that cannot be taken back: downstream
scanners read it within minutes, and GitHub's own support has to be asked to
withdraw it. Handing an agent a token that can publish is handing it a mistake
that is already out.

So the token lives in this repository's Actions secrets, where the agent cannot
read it, and reaches GitHub only through the workflows below. **None of them
publishes.** That is not a setting; there is no code here that sets a state to
published, and
[`tests/test_advisories.py`](tests/test_advisories.py) fails if any appears.

## The capabilities

`recipient` marks the capabilities that take a recipient key, which is every one
whose result can carry an embargoed advisory's fields.

| Workflow                                                                      | Does                                                 | Refuses                                                           | `recipient` |
| ----------------------------------------------------------------------------- | ---------------------------------------------------- | ----------------------------------------------------------------- | --- |
| [`advisory-list`](.github/workflows/advisory-list.yaml)                       | Lists the advisories, in a state or in all of them   |                                                                   | yes |
| [`advisory-get`](.github/workflows/advisory-get.yaml)                         | Reads one advisory                                   |                                                                   | yes |
| [`advisory-draft-create`](.github/workflows/advisory-draft-create.yaml)       | Creates an advisory in draft, which stays private    | A payload carrying a state, or any field outside the writable set  | yes, and its fields may be sealed going in |
| [`advisory-draft-update`](.github/workflows/advisory-draft-update.yaml)       | Changes the text of an advisory that is not published | The same payloads, and any write to a published advisory          | yes, and its fields may be sealed going in |
| [`advisory-publish`](.github/workflows/advisory-publish.yaml)                 | Publishes an advisory, which discloses it to everybody | A closed advisory, and a confirmation naming a different advisory  | no, a published advisory is public |
| [`advisory-close`](.github/workflows/advisory-close.yaml)                     | Closes an advisory, which is how a report is declined | A published advisory                                              | yes |
| [`advisory-request-cve`](.github/workflows/advisory-request-cve.yaml)         | Asks GitHub for a CVE                                | An advisory that is not published yet                             | no, the advisory is published |
| [`advisory-fork-create`](.github/workflows/advisory-fork-create.yaml)         | Starts the advisory's temporary private fork, or reports the one it has | Nothing: the fork is private, so starting one discloses nothing    | no, a fork's location is not embargoed |
| [`advisory-comment-create`](.github/workflows/advisory-comment-create.yaml)   | Comments on an advisory, which is how a report is answered | An empty body, because no comment can be deleted                  | no result to seal, but the body may be sealed going in |

`advisory-publish` takes the identifier twice and the two have to match.
Publishing is the one act here that cannot be taken back, and one field holding a
mistyped or mispasted identifier publishes whichever advisory that identifier
names, so the second field is what makes the target deliberate. The result says
under `published` whether that run was the one that published it. It refuses a closed advisory, because closing
declined the report and reversing that belongs where it was closed, and it
reports an advisory GitHub has already published rather than patching it.

Whether an advisory *should* be published is not a question any of this
answers. An advisory whose fix has not shipped on every supported line
discloses a working defect to people with nowhere to upgrade to.

`advisory-fork-create` is the button on the advisory page, which starts the
private fork a fix is written in before the advisory is published. It reads the
advisory before it asks for one, because GitHub documents no answer for a second
request: the statuses listed for that endpoint are 400, 403, 404 and 422, and
none of them is named for a fork that already exists. So the capability doubles
as the way to find the fork of an advisory that has one.

Fork creation asks for a **role** as well as the token's permission, and the role
is the half no token setting supplies: a repository administrator, an
organization owner, a security manager, a custom role that manages security
advisories, or the reporter while they are a collaborator on the advisory. A run
that answers 403 while the token carries the advisories permission is saying the
token's user holds none of those on `pnpm/pnpm`, and no permission added to the
token will change it.

`advisory-comment-create` answers a report. A comment on an unpublished
advisory is internal: GitHub serves those only to callers with write access to
the advisory and hands a read-only caller an empty list. So the comment itself
discloses nothing GitHub does not already, which is what separates commenting
from publishing and why it asks for the identifier once rather than twice. It
asks for a role on the same terms the fork does: an advisory collaborator, a
security manager, or a repository administrator.

**The body is not private unless it is sealed.** A dispatch input is set in the
run's `env:` block, and the runner echoes that block into the log, so a body sent
in the clear is disclosed by the act of dispatching it, whatever state the
advisory is in. The token escapes this only because Actions masks a secret's
value, and a dispatch input is not a secret. [Sealing a dispatch
input](#sealing-a-dispatch-input) is how a body that may not be published goes
through anyway; without it, that comment belongs in a browser.

A comment also cannot be deleted. The API creates one and edits one and offers
no `DELETE`, so the result says the comment was created even where GitHub
answered with something that was not a comment record. A result that read as a
failure would invite a second dispatch, and the advisory would carry both.

Publishing, withdrawing, and correcting a published advisory are absent. Each of
them is read by people and machines the moment it happens, so each is a person's
act in a browser.

The writable fields are `summary`, `description`, `severity`,
`cvss_vector_string`, `cwe_ids`, `vulnerabilities`, `credits`,
`collaborating_users` and `collaborating_teams`. A field outside that set is
refused by name rather than passed through, so a field GitHub adds later cannot
reach the API from here until somebody adds it on purpose.

## What a run may say about an advisory

A run's log and its artifacts are readable by whoever can read the repository the
run happened in. An advisory that is not published is embargoed: its summary
names the defect and its affected products name the package and the versions.
Writing that into a public run would disclose it, and no later edit of the log
takes it back.

So a capability reports an advisory whole in two cases, and in no others:

- **This repository is private.** The log is then as closed as the advisory.
- **The advisory is published.** GitHub has already disclosed every field.

Any other advisory is reported two ways. Dispatched with a recipient key, the
embargoed fields are encrypted to it and the log holds ciphertext. Dispatched
without one, they are cut, and the run says that it cut them. Either way the
clear part of the record is the same: the identifier, and nothing else about the
advisory.

A temporary private fork is reported from either mode. No field of one names the
defect, its name holds only the identifier, which the cut mode shows anyway, and
the fork itself is private. Cutting it would leave the capability useless in the
mode this repository is in.
[`tools/lib/redaction.py`](tools/lib/redaction.py) is the whole rule and
[`tests/test_redaction.py`](tests/test_redaction.py) is the whole decision.

> [!IMPORTANT]
> This repository is public, so every capability either seals an embargoed
> advisory or cuts it. A recipient key is how an agent reads a report's text
> through it without making the repository private.

## Reading an embargoed advisory

A private repository's Actions minutes are metered and a public repository's are
not, so this repository is public and its runs are world-readable. The way
through is to encrypt the embargoed fields to a key the run is given, and to
leave in clear only what a caller needs in order to act on the result.

```bash
python3 tools/keygen.py --out ~/.config/remote-control-pnpm/advisory-key > public-key.txt
```

The one line on standard output is the **public** key; the private key goes to
the file, readable by its owner alone. Dispatch the public key:

```bash
gh api -X POST repos/khai-slop-labs/remote-control-pnpm/actions/workflows/advisory-get.yaml/dispatches \
  -f ref=master -f 'inputs[ghsa]=GHSA-xxxx-xxxx-xxxx' -f "inputs[recipient]=$(cat public-key.txt)"
```

The run's result then carries a `sealed` object in place of the embargoed
fields. Open it with the private key:

```bash
python3 tools/decrypt.py result.json --key ~/.config/remote-control-pnpm/advisory-key
```

A public key encrypts and only the private key generated with it decrypts, so
naming the public key in a public dispatch discloses nothing. The private key
never leaves the machine that generated it: no dispatch input carries it, no
workflow reads it, and this repository refuses to commit it.

The key is throwaway. Generating one per advisory costs a command and means a
key that does leak opens one result.

### What stays in clear

The identifier, the names of the fields that were sealed, and the scheme they
were sealed with.

The identifier is not public. GitHub mints it when a report is filed, and the
page 404s for anyone without access to the repository it was filed on. It is
kept in clear because a caller addresses a follow-up dispatch with it, and
because a run whose result will not open cannot be diagnosed without knowing
which advisory it was for. Everything else, the state and the timestamps
included, is sealed: a log that carried the state would tell a reader which
reports were closed without ever being published, and GitHub discloses that
nowhere else.

The field names are the same for every advisory GitHub serves, and they
separate a field that was sealed from one the advisory never carried.

A published advisory passes through unencrypted, because encrypting what GitHub
already discloses would hide it from the reader for nothing. A temporary private
fork is reported in clear for the same reason: no field of one names the defect.

### What sealing the state does not cover

A dispatch's own inputs are as readable as its log. Asking `advisory-list` for
one state therefore discloses the state of every advisory it returns, however
little each record carries, because the request named it. Sealing each record's
state narrows what a reader learns from a listing of `any`, and from a
`advisory-get`, to the identifiers alone. It does not make a filtered listing
private. Where that matters, ask for `any` and read the states from the opened
result.

What no projection of a *result* can cover is an input. A comment's body and a
draft's fields are text a dispatcher typed, so they are in the log before the
capability runs at all, and the recipient key seals the answer to a request that
was already public. That is what [Sealing a dispatch
input](#sealing-a-dispatch-input) is for, and it runs the other way: to the
control's key rather than to the agent's.

Three inputs can be sealed, and they are the three that can carry an advisory's
own text: `comment-create`'s body, and the fields of `draft-create` and
`draft-update`. Every other capability is addressed by an identifier and a
state, which are not secrets.

### What a key has to be

A dispatch that names a key the run will not accept is refused before any
request to GitHub, so a weak key stops the run rather than sealing a result to
it. The checks, in the order they run:

| Check | What it proves |
|---|---|
| The `rcpk1` prefix and base64url | It is a key and not something else pasted |
| 1216 bytes | A paste was not truncated |
| The ML-KEM half, by the library | Every one of its 768 coefficients falls below the modulus. Of 2000 halves of random bytes the library accepted none |
| The X25519 half, by attempting an exchange | It is not a point of small order, which would leave that half of the hybrid contributing nothing |
| At least 192 distinct byte values | It is not one of the low-valued halves the modulus check does admit. A generated key holds 246 to 256 |

Only the last is a heuristic, and it guards the post-quantum half: an all-zero
ML-KEM half beside a generated X25519 half passes every sound check.

### The algorithm

HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)) in base mode,
with hybrid **ML-KEM-768 + X25519** key encapsulation, HKDF-SHA256 and
ChaCha20-Poly1305. Every primitive comes from
[`cryptography`](https://pypi.org/project/cryptography/); nothing here composes
a construction of its own.

Two choices are worth the words:

- **The KEM is hybrid.** A ciphertext written into a public run's log stays
  there, so it has to resist somebody who keeps it until there is a quantum
  computer to read it with. The X25519 half keeps the classical guarantee that
  ML-KEM alone would give up.
- **The advisory is bound into the key schedule.** A ciphertext cut from one
  advisory's result and pasted under another's identifier fails to open rather
  than being read as that advisory's text.

The recipient's key is not used on the advisory's text. The KEM encapsulates a
fresh symmetric key and ChaCha20-Poly1305 encrypts the text under that, so the
public-key operation runs once on a fixed-size secret. The ciphertext is
therefore 1136 bytes longer than its plaintext at every size, and a megabyte
seals in about four milliseconds.

## Sealing a dispatch input

The recipient key seals what comes back. This seals what goes in, and it is a
separate key running the other way, because the side that has to read is the
other side.

| | Recipient key | Control key |
|---|---|---|
| Seals | the result coming back | the request going in |
| Generated by | the agent, per advisory | the owner, once |
| Private half lives | on the agent's machine | in the `RC_CONTROL_KEY` secret |
| A leak opens | that one result | every request ever sealed to it |

Neither can do the other's job and neither opens the other's traffic, which is
the point of there being two. The ciphertexts are bound under different labels,
so a result does not open as a request even where one key holds both ends.

### Setting the control key up

The owner generates the pair and nothing else does. `tools/keygen.py` prints the
private half to a file, and whichever session runs it has that half in its
transcript from then on.

```bash
just keygen-venv ~/.config/remote-control-pnpm/control-key
```

That builds a virtual environment, installs the runtime lock by hash, generates
the pair and removes the environment again — including where a step fails, which
is the case that happens, since `keygen` refuses a destination that already
exists. A machine with no `cryptography` gains none. Where the dependency is already installed, `just keygen` is the same
thing without the environment.

Put the **private** half in the repository secret `RC_CONTROL_KEY`, under
Settings, Secrets and variables, Actions. That is the one place it belongs and
the one direction it travels: the public half is derived from it and printed by
the `control-key` workflow, so nothing needs a second copy.

> [!IMPORTANT]
> The private half must never be a dispatch input. A dispatch's inputs are
> echoed into a log that persists, so publishing it there would open every
> request ever sealed to it while leaving everyone believing they were
> confidential, which is worse than not encrypting at all.

### Sealing an input

Fetch the public half from a run of
[`control-key`](.github/workflows/control-key.yaml), and seal to it:

```bash
gh workflow run control-key.yaml
# then, from that run's log:
python3 tools/seal.py --capability comment-create --ghsa GHSA-xxxx-xxxx-xxxx \
  --key public-key.txt --in reply.txt
```

Dispatch what it prints as the ordinary input. An input in the clear still
works, so a dispatcher who was never told about sealing is unaffected.

The ciphertext is bound to **one capability and one advisory**. Pasted into
another dispatch it fails to open rather than being read as that dispatch's
input, which is what stops a reply to one report becoming the text of another
advisory. `draft-create` is the exception and cannot be otherwise: it files the
advisory, so there is no identifier yet, and its ciphertext is bound to the
capability alone. A replay could file the same draft twice — but whoever can
replay it already holds the `actions: write` that dispatching needs and could
file a draft of their own, so what the replay gains is a second private draft of
text it cannot read.

### What the run may say about a sealed request

Nothing it opened, and nothing recovered from failing to open it.

GitHub's own words for a declined request are withheld as well, which is the
part that is easy to miss: a validation message can quote the value it refused,
and this repository is public, so repeating it would publish the plaintext in
the one place the sealing was spent on. A sealed request that GitHub declines is
reported by its status and the length of its answer. The wording is withheld
whole rather than searched for the plaintext, because a scan would have to match
text GitHub may have re-encoded, truncated or normalised, and a scrubber that
usually works reads as a guarantee while being none.

The eight capabilities that carry nothing secret keep GitHub's wording.

### What this changes about what the control is

Before this, the control held a token that writes and no key that reads. It now
holds a key that decrypts, and that is a change in kind rather than in degree.
Three things keep it as small as the purpose allows:

- **Only three capabilities are given it.** The six addressed by an identifier
  and a state are handed nothing, because they carry nothing worth sealing.
- **It is set on the one step that spends it**, as the advisory token is, so the
  third-party actions in the same job never have it in their environment.
- **It is one secret with one reader.** The `control-key` workflow derives the
  public half from it and is given no advisory token at all.

What none of that changes: the private half is long-lived where a recipient key
is throwaway, and the ciphertexts sit in a public log permanently. A recipient
key that leaks opens one result; this one opens every request ever sealed to it,
including those sealed before it leaked. **Rotate it on a schedule, and rotate
it whenever a session that might have held it is in doubt.** Rotating means
`just keygen-venv`, replacing the secret, and checking that a `control-key` run
derives the new public half; sealing to the old one then fails to open, which is
the failure you want rather than the silence you do not.

> [!TIP]
> If the control repository is private, none of this is needed: the log is then
> as closed as the advisory, inputs included, and `redaction.py` reports every
> record whole. This exists because the repository is public, and a public
> repository's Actions minutes are not metered.

## Setting it up

The token goes in one place, which is this repository's secret
`PNPM_ADVISORY_TOKEN`, under Settings, Secrets and variables, Actions. Then
decide whether this repository is private, per the section above. Which kind of
token it is decides the rest.

### A fine-grained token

Give it **Repository security advisories: Read and write** on `pnpm/pnpm`
alone, and no other permission and no other repository.

Where the resource owner is an organization, GitHub's default policy is that
"An organization owner must approve each fine-grained personal access token
that can access the organization", and a member creating one is not an
exception. Until it is approved it reads only public resources, which a listing
reports as having proved nothing rather than as an empty queue.

### A classic token

A classic token is subject to no approval at all, which is the reason to reach
for one: GitHub's policy is that "Only fine-grained personal access tokens, not
personal access tokens (classic), are subject to approval."

GitHub's advisory endpoints name `repo` and `repository_advisories:read` /
`repository_advisories:write`. The scopes page defines neither of the latter
two, so whether they can be ticked is answered by the token creation page
rather than from here. Tick as little as that page allows: a run refuses a
token carrying any scope no capability here uses, and reports whether the reach
it does carry is wide.

### What no setting here narrows

The token can publish. That is GitHub's permission model: read and write is one
permission, and publishing is a write. What stops a publish is this repository,
not the token, which is why the token belongs in no other place than this one.

A classic token's reach is the other half of that, and is larger. Its scopes are
not per-repository, so `repo`, whose own description is "full access to public
and private repositories", reaches every repository its owner can rather than
the one these capabilities touch. This repository spends the token on one API,
sets it on the one step that spends it rather than on the job every action
shares, prints it nowhere, and scans every commit for it. None of that changes
what a copy taken out of the secret would be worth. Only the scopes chosen when
the token was created do.

## Driving it

Every capability is a `workflow_dispatch`, so an agent needs only `actions: write`
on this repository and nothing at all on `pnpm/pnpm`:

```bash
gh api -X POST repos/khai-slop-labs/remote-control-pnpm/actions/workflows/advisory-list.yaml/dispatches \
  -f ref=master -f 'inputs[state]=triage'
```

The run's result is JSON, written to the job summary and uploaded as the `result`
artifact. Pass `inputs[recipient]` to receive an embargoed advisory's fields
encrypted; see [Reading an embargoed advisory](#reading-an-embargoed-advisory).

A failed run says which kind of failure it was on its last line: `REFUSED` for a
request this remote control does not perform, `FAULT` for something broken here
or at GitHub, and `UNPROVEN` for a listing that ran but established nothing
about the token, which is the one failure that still carries a result worth
reading. See
[When a run cannot prove it saw anything](#when-a-run-cannot-prove-it-saw-anything). [`AGENTS.md`](AGENTS.md) is the agent-facing procedure: how to find the
run a dispatch started, how to read its result, and how to tell a refusal from a
fault.

## How the workflows are kept honest

Each capability workflow is a dispatch, a fork guard, `permissions: contents: read`,
an `env:` block, and the one composite action in
[`.github/actions/capability`](.github/actions/capability). The action is one
command, `python3 tools/advisory.py`, and the workflows run no shell at all.

That is deliberate. Capturing the result, printing it without the runner reading
it as a command, fencing it into the step summary and mapping the exit status
were twenty lines of shell inside the action, checked by no typechecker, no
linter and no test. One of those lines had to stay exactly as written:
`set -uo pipefail` without `-e`, because `-e` aborts the step at the
capability's own non-zero exit, before the result is read at all. A tidying pass
that adds the missing letter turns every refusal into a bare failed step. The
logic is in [`tools/lib/result.py`](tools/lib/result.py) now, under mypy and
[`tests/test_result.py`](tests/test_result.py).

Four properties cannot be checked by reading one file, and
[`tests/test_workflows.py`](tests/test_workflows.py) checks them instead:

- The set of workflows and the set of capabilities are the same set, so neither
  can gain a member the other lacks.
- Every workflow refuses to run outside this repository.
- Every workflow asks for no permission beyond reading the code.
- Every dispatch input is given a name in an `env:` block rather than pasted
  into a command, so no input ever reaches a shell.

## When a run cannot prove it saw anything

`advisory-list` reports a `reach` record beside the listing, and the run fails
with a distinct status when that record says the listing proved nothing.

The case it exists for: a fine-grained token whose resource owner is an
organization waits for an owner to approve it, and GitHub's words for the
meantime are *"Your token will only be able to read public resources until it is
approved."* A public repository's published advisories are a public resource, so
an unapproved token answers 200, lists them, and the run exits zero reporting an
empty queue. A token scoped to the wrong account or missing the advisories
permission lands in the same place.

No request tells that apart from a repository with no open reports. Both are
200, both carry only published advisories, and every `state` filter answers 200
with an empty body either way, which was measured rather than assumed. So the
guard does not claim to tell them apart. It reports whether the listing carried
an advisory GitHub does not disclose, and fails the run when it did not, because
an agent that reads `count: 0` as "no reports to triage" has been misled by a
token nobody told it was pending, and a missed report is what this exists to
prevent.

The result is written before the status is decided, so a failed run of this kind
still carries the listing and the reason.
[`tools/lib/reach.py`](tools/lib/reach.py) is the whole rule.

## Development

Install what the scripts need and what checks them, once per checkout:

```bash
pip install --require-hashes -r tools/requirements-dev.txt
```

Both lockfiles are compiled from the `.in` files beside them and carry every
transitive requirement with its hashes, so one missing hash refuses the whole
file rather than installing most of it.
[`test.yaml`](.github/workflows/test.yaml) installs this same file, which is
what makes a checkout's verdict and CI's the same verdict: a checker of another
version answers a question nobody asked.

The Python is typed, linted and tested.
[`test.yaml`](.github/workflows/test.yaml) runs the same three commands a
checkout does:

```bash
just check-python
```

```bash
just check-shell
```

```bash
just test
```

```bash
just check
```

Install the git hooks once per checkout:

```bash
just install-git-hooks
```

### Not publishing a credential by accident

This repository is public, so a commit is a publication, and the thing most
likely to be published by accident is a token. All three hooks scan for one,
through [`tools/lib/secrets.py`](tools/lib/secrets.py):

| Hook         | Reads                                                    |
| ------------ | -------------------------------------------------------- |
| `pre-commit` | the staged patch, while the fix is still `git reset`     |
| `commit-msg` | the message being written                                |
| `pre-push`   | every commit the push would send, message and added lines |

It looks for a GitHub token by any of its documented prefixes, an npm token, an
AWS access key identifier, a PEM private key header, a recipient private key
from `tools/keygen.py`, and a credential inside a URL, which is the shape a git
remote cloned with a token has. A prefix alone is
not a finding, so this repository's own prose about the prefixes passes; a
finding needs the prefix and a secret-shaped run behind it.

Two properties are worth knowing before you meet one:

- **The report never prints the value.** It names the kind and shows the prefix.
  Printing the whole thing would copy it into a terminal and a scrollback.
- **Only added lines are scanned.** A patch that takes a token *out* of a file
  carries it on the removed lines, and rejecting that patch would leave no way
  to fix a leak except turning every check off.

There is no way to mark a credential as intended. GitHub's own push protection
scans a public repository's pushes for the same shapes; this answers first,
locally, and names the line.

- [`tools/advisory.py`](tools/advisory.py) is the entry point the workflows call.
  It reads its one subcommand from the command line and every value from the
  environment.
- [`tools/lib/`](tools/lib) holds one module per concern, each with a docstring
  saying what it is for.
- [`tools/githook.py`](tools/githook.py) is what the hooks in
  [`.githooks/`](.githooks) run.
