# Driving this remote control, and working on it

This repository is a remote control for [pnpm](https://github.com/pnpm/pnpm)'s
security advisories. You dispatch a workflow; the workflow holds the token and
performs one narrow act with it. [`README.md`](README.md) says what each
capability does and why the token is not in your container. This file is the
procedure.

## Driving it

You need `actions: write` on this repository. You need nothing on `pnpm/pnpm`.

### 0. Generate a key, if you want to read an advisory that is not published

This repository is public, so a run's log is public. An embargoed advisory's
fields reach you encrypted or not at all. Generate the pair first:

```bash
just keygen /tmp/advisory-key > /tmp/public-key.txt
```

On a machine without `cryptography`, `just keygen-venv` is the same thing in a
virtual environment it builds and removes, so nothing is installed.

Keep the private key out of your own output. Do not `cat` it, do not pass it to
a command whose output you will read, and do not put it in a commit. The public
key is the one you dispatch and the one you may print.

Skip this step for a published advisory, and for `advisory-request-cve`,
`advisory-fork-create` and `advisory-comment-create`: none of them has an
embargoed field to seal, and sealing what is already public would only make the
run harder to read.

### 0b. Seal the input, if it carries text that may not be published

A dispatch input is echoed into the run's log and this repository is public, so
whatever you type into `body` or `fields` is published by the act of dispatching
it. Three capabilities take a sealed input instead: `comment-create`,
`draft-create` and `draft-update`.

```bash
gh workflow run control-key.yaml
# read the public key from that run, into public-key.txt, then:
just seal --capability comment-create --ghsa GHSA-xxxx-xxxx-xxxx \
  --key public-key.txt --in reply.txt
```

Dispatch what it prints as the ordinary input. The ciphertext is bound to that
one capability and that one advisory, so a paste into another dispatch refuses
rather than being read as its input.

An input in the clear still works and is the right thing where the text may be
published anyway. Sealing text that is already public costs a step and makes the
run harder to read.

Do not seal with a key you kept from an earlier run. Derive it fresh from
`control-key`: the secret can be rotated, and a stale public half seals to a key
the control no longer holds, which nothing reports until the request fails to
open.

### 1. Dispatch

```bash
gh api -X POST repos/khai-slop-labs/remote-control-pnpm/actions/workflows/advisory-get.yaml/dispatches \
  -f ref=master -f 'inputs[ghsa]=GHSA-xxxx-xxxx-xxxx' \
  -f "inputs[recipient]=$(cat /tmp/public-key.txt)"
```

A dispatch answers `204` with no body, so it tells you nothing about the run it
started. Note the time before you send it.

A key the run will not accept is refused before any request to GitHub, so a bad
paste costs you a run and discloses nothing. Generate the key; do not compose
one.

### 2. Find the run

```bash
gh api 'repos/khai-slop-labs/remote-control-pnpm/actions/workflows/advisory-get.yaml/runs?per_page=5' \
  --jq '.workflow_runs[] | {id, created_at, status, conclusion}'
```

Match by `created_at`, not by position: every capability queues behind every
other, so a run you did not start may be ahead of yours. Poll until `status` is
`completed`. Do not sleep in a loop tighter than the runner can start a job,
which is tens of seconds.

### 3. Read the result

The result is JSON. Take it from the artifact, which is the copy that is not
interleaved with narration:

```bash
gh api repos/khai-slop-labs/remote-control-pnpm/actions/runs/RUN_ID/artifacts \
  --jq '.artifacts[] | select(.name == "result") | .id'
```

```bash
gh api repos/khai-slop-labs/remote-control-pnpm/actions/artifacts/ARTIFACT_ID/zip > result.zip
```

The job summary holds the same JSON in a fenced block, and the log holds it
between a pair of `::stop-commands::` markers. Either is a fallback; neither is
easier to parse.

### 4. Open the sealed fields

A record whose embargoed fields were sealed carries a `sealed` object in place of
them, holding the scheme, the advisory's identifier, the names of the fields and
one base64url string. The clear part of the record is beside it.

```bash
just decrypt result.json /tmp/advisory-key
```

That prints the record as it would have been reported had nothing been
embargoed. A record carrying `redacted` instead was reported to a run that was
dispatched without a key; dispatch again with one.

## Reading an outcome

The run's conclusion and the last line of the result say two different things,
and you need both.

| What you see                                        | What happened                                                                                 |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `success`, and the log ends `REMOTE CONTROL OK`     | The capability ran. The artifact holds the answer, as JSON a parser reads whole.               |
| `failure`, and the log says `REFUSED: ...`          | The request was understood and is not one this remote control performs. Ask for something else. |
| `failure`, and the log says `UNPROVEN: ...`         | The listing ran and proved nothing about the token. Read it, but **do not** report an empty queue. See below. |
| `failure`, and the log says `FAULT: ...`            | Something here or at GitHub is broken. Do not retry. Report it.                               |
| `success` with no `REMOTE CONTROL OK` in the log    | Cannot happen: the action fails the run instead. If you see it, the action was edited.         |

An exit of zero is not evidence on its own. A step whose program was killed
exits zero with an empty result, and an empty result reads exactly like an
advisory list with nothing in it. That is what the last line is for.

### `UNPROVEN` is the one outcome that carries a usable result

The run failed and the result is still whole: `advisory-list` writes it before
the exit status is decided, so the artifact and the summary hold the listing,
its `reach` record and the reason. Read all of it.

What it means is that the listing carried no advisory outside the published
state. Two things look identical here and no request separates them:

- the repository genuinely has no open reports, or
- the token cannot see them, because it is awaiting an organization owner's
  approval, is scoped to the wrong account, or lacks the advisories permission.

An unapproved token reads only public resources, and a public repository's
published advisories are public, so such a token answers 200 and lists them.

The listing's `token` record says what the answers reported the token to be,
and narrows which of those two causes is open: a token reported as `classic`
named a scope, so it is not one awaiting an owner's approval. One reported as
`unscoped` named none, which a fine-grained token, a classic token with nothing
ticked, and a GitHub App's token all do, so it rules nothing out. The record
names no scope the token holds, because this repository is public.

**Do not report that there is nothing to triage.** Say that the listing proved
nothing and name both causes. The way to settle it is a browser: if the advisory
page shows reports the listing does not, the token is the problem, and that is
the owner's to fix. A listing that asked only for `published` advisories is
never `UNPROVEN`, because that is the one state GitHub discloses.

## The refusals you will meet

- **`is not an advisory identifier`.** The identifier is spelled
  `GHSA-xxxx-xxxx-xxxx`, lowercase. Do not pass a URL, a CVE, or a path.
- **`is published, and a published advisory is ... edited by hand`.** The
  advisory is live. Say what needs changing and leave it to a person.
- **`a write may not carry state`.** You asked to publish or to close by way of
  a field. Each is a capability of its own:
  [`advisory-publish`](.github/workflows/advisory-publish.yaml) and
  [`advisory-close`](.github/workflows/advisory-close.yaml).
- **`publishing asks for the identifier twice`.** The confirmation named a
  different advisory from the one being published. Give the same identifier in
  both fields, having checked which advisory it is.
- **`closing declined the report, so publishing it`.** The advisory is closed.
  Reopening it is a decision taken where it was closed, not from here.
- **`these fields are not written from here`.** The field is outside the
  writable set. [`README.md`](README.md) lists the set.
- **`a CVE is requested only for a published advisory`.** The request would
  disclose an advisory GitHub has not. Wait until it is published.
- **`a comment needs a body`.** The body field was empty or held only
  whitespace. A comment cannot be deleted through the API, so an empty one is
  refused rather than posted and then edited.
- **`this input is sealed and RC_CONTROL_KEY is not set`.** The dispatch carried
  ciphertext and the repository has no control key, so nothing in the run can
  open it. Either dispatch in the clear or ask the owner to set that secret.
- **`the sealed input of ... would not open`.** The ciphertext was sealed to
  another key, for another capability, or for another advisory. Seal it again
  for the dispatch you are actually making, with a public key read from a fresh
  `control-key` run.
- **`takes no sealed input`** from `tools/seal.py`. Only `comment-create`,
  `draft-create` and `draft-update` carry text worth sealing. Everything else is
  addressed by an identifier and a state, neither of which is a secret.
- **`holds the private half`** from `tools/seal.py`. You pointed `--key` at the
  key that decrypts. Seal to the public half, and move that file somewhere only
  its owner reads.
- **403 from `advisory-fork-create`.** Fork creation asks for a role as well as
  the token's permission, and the role is the half no token setting supplies: an
  administrator, an organization owner, a security manager, a custom role that
  manages advisories, or the reporter while they are a collaborator on it. The
  token's user holds none of those. Do not ask for the token to be widened; say
  which role is missing.
- **`the token carries ..., which no capability here uses`.** The secret holds a
  classic token with a scope outside the set these capabilities call for. A
  classic token's scopes are not per-repository, so each one reaches every
  repository its owner can. Untick them on the token itself. Do not widen the
  accepted set to make a run pass; that is the one thing the check is for.
- **404, `is not there, or the token cannot see it`.** The advisory may exist
  and be invisible to this token. If you can open it in a browser and this
  cannot, the token reads only public resources, not the identifier wrong: a
  fine-grained token awaiting approval and a classic token in an organization
  that restricts them both read exactly that much.
- **`the result is cut`** on stderr. The advisory is embargoed and this
  repository is public, so you got its identifier and not its text. Read it on
  GitHub, or ask the owner to make this repository private.

## What not to do

- **Do not publish an advisory you were not asked to publish.**
  `advisory-publish` exists and the token can use it, so what stops a mistake
  here is judgment rather than absence. Publishing discloses the advisory to
  everybody and cannot be taken back, and an advisory whose fix has not shipped
  on every supported line discloses a working defect to people with nowhere to
  upgrade to. Say which advisories should be published, and let the owner
  decide.
- **Do not put an embargoed advisory's text in an unsealed input.** The body of
  a comment and the fields of a draft are dispatch inputs, and every dispatch
  input is named in the run's `env:` block, which the runner echoes into a log
  this public repository serves to anybody. A secret's value is masked there and
  an input's is not, so an unsealed input is published the moment it is
  dispatched, whatever state the advisory is in. Seal it first, per step 0b.
  Nothing in the *result* can fix this after the fact: by the time a capability
  runs, the request has already said it.
- **Do not ask for the control key, print it, or seal with a copy of it.** The
  private half is the repository secret `RC_CONTROL_KEY` and opens every request
  ever sealed to it. Only the owner generates it and only the capabilities read
  it. The public half is derived and printed by `control-key`; read it from a
  run rather than keeping it, because a kept copy outlives a rotation.
- **Do not run `tools/keygen.py` to make a control key.** It prints the private
  half, so whichever session runs it holds that half in its transcript from then
  on. The owner generates that pair on their own machine.
- **Do not ask for the token, print it, or copy it anywhere.** It is a secret of
  this repository and the capabilities are the only thing that reads it.
- **Do not widen a permission to get a run to pass.** A capability workflow asks
  for `contents: read` and that is all any of them needs.
- **Do not put shell back into the action.** Its step is one command because
  everything it used to do in shell was checked by nothing, and one of its lines
  had to stay exactly as written. Logic belongs in
  [`tools/lib/`](tools/lib), under mypy and a test.
- **Do not write an advisory's text into a commit, an issue, or a file here.**
  This repository is the control, not the record.

## Working on this repository

### Layout

- [`tools/advisory.py`](tools/advisory.py) is the entry point the workflows call.
  It takes one subcommand on the command line and every value from the
  environment, so no dispatch input ever reaches a shell.
- [`tools/lib/`](tools/lib) holds one module per concern. Read the docstring
  before changing one: each says what it is for and, where it matters, what went
  wrong without it.
- [`tools/keygen.py`](tools/keygen.py), [`tools/decrypt.py`](tools/decrypt.py)
  and [`tools/seal.py`](tools/seal.py) are the local commands. They run on your
  machine and never in a workflow: `keygen` prints a private key, `decrypt`
  reads one, and `seal` encrypts to a public key a workflow printed.
- [`tools/control_key.py`](tools/control_key.py) is the exception that proves
  that rule: it runs **in** a workflow, reads the control's private key from the
  secret, and prints only the public half. It is driven by
  [`control-key.yaml`](.github/workflows/control-key.yaml), which is deliberately
  not a capability — it makes no request to GitHub and is given no advisory
  token.
- [`tools/githook.py`](tools/githook.py) is what [`.githooks/`](.githooks) runs.
- [`tests/`](tests) holds one file per module, plus
  [`tests/test_workflows.py`](tests/test_workflows.py), which holds the workflow
  files to the properties no single file shows.

### Adding a capability

A capability is a method on `Capabilities`, an entry in `COMMANDS`, and a
workflow named `advisory-<command>.yaml`. The three are held equal by
[`tests/test_workflows.py`](tests/test_workflows.py), so adding two of the three
fails the tests rather than shipping a half-wired control.

Before writing it, say what it discloses and what it cannot take back. A
capability that discloses nothing and is reversible belongs here. One that does
either belongs in a browser.

Then say whether its result can carry an embargoed advisory's fields. If it can,
it takes a `recipient` input and its name goes in `SEALING` in
[`tests/test_workflows.py`](tests/test_workflows.py). If it cannot, it takes no
such input and the workflow's header comment says why, because an input a
capability ignores reads as encryption that is not happening.

Then say the same of its *input*. A capability whose input can carry an
advisory's own text is named in `SEALS_INPUT` in
[`tools/lib/sealed.py`](tools/lib/sealed.py) and is handed `control_key` by its
workflow; one whose input is an identifier and a state is handed nothing that
decrypts. Widening that set widens what a leaked control key opens, so it is not
done to make a capability tidier.

### Before committing

Install what the scripts need and what checks them, once:

```bash
pip install --require-hashes -r tools/requirements-dev.txt
```

Both `.txt` files are lockfiles compiled from the `.in` files beside them, and
each holds every transitive requirement with its hashes. `--require-hashes`
refuses the whole file if one requirement is missing one.
[`tools/requirements.txt`](tools/requirements.txt) is the runtime half and is
what a capability run installs, so that a job holding the token installs what
the capability imports and no checker.

To change a version, edit the `.in` file and recompile both:

```bash
just lock
```

That needs [uv](https://docs.astral.sh/uv/), which compiles the locks and never
runs in a workflow: a capability installs with the interpreter's own pip, so the
job that holds the token gains no tool for the lock's sake. It resolves for every
platform at once, so one lock serves CI and a checkout on any machine, and it
resolves for the interpreter version the workflows set rather than the one you
happen to have.

```bash
just check
```

That is `mypy`, `ruff check`, `ruff format --check`, `shellcheck` over the hooks
and the tests, which is what [`test.yaml`](.github/workflows/test.yaml) runs.
Install the hooks once:

```bash
just install-git-hooks
```

### Pushing

[`.claude/settings.json`](.claude/settings.json) pre-approves `git push`, so a
session working here lands its own commits instead of stopping for approval on
each one. The check that makes that safe is `pre-push`, which runs the
credential scan and the message checks again over every commit the push would
send, so a push is judged by something that reads the commits rather than by a
prompt that reads the command.

The rule is tracked, so it reaches every clone. It covers `git push` and nothing
else; ask the owner before widening it.

### Never publish a credential

This repository is public, so a commit is a publication and rewriting the
history afterwards does not take it back. Three hooks scan for a credential:
`pre-commit` reads the staged patch, `commit-msg` reads the message, and
`pre-push` reads every commit the push would send. They look for a GitHub token
by any of its documented prefixes, an npm token, an AWS access key identifier, a
PEM private key header, a recipient private key from `tools/keygen.py`, and a
credential inside a URL, which is the shape your own checkout's remote has.

If one fires:

1. **Revoke the credential first.** Assume it is compromised: it has been on a
   disk, in a shell's history and in a hook's input. Do not reorder these steps.
2. Take it out of the commit, by `git reset`, an amend, or a rebase.
3. Say what fired, to whoever owns the credential.

Do not pass `--no-verify`, do not edit the hook, and do not look for a way to
mark the value as intended. There is none, on purpose. If a hook fires on
something that is genuinely not a credential, say so and leave the commit
unmade; the fix is a narrower pattern in
[`tools/lib/secrets.py`](tools/lib/secrets.py) with a test beside it.

Writing *about* a credential's shape is fine. A prefix alone is not a finding,
so this file naming `ghp_` and `github_pat_` passes. A test that needs a
token-shaped fixture assembles it from parts, so that no file holds a literal
its own `pre-commit` would find.

### Commit messages

[Conventional Commits](https://www.conventionalcommits.org/): a
`type(scope): subject` header, the type from the usual set, a `!` for a breaking
change.

The hooks reject four things, and the reports they print say how to fix each:

- A subject spanning more than one line. Git joins every line up to the first
  blank one, so each of them lands in the title.
- A subject past 72 characters. GitHub truncates it and folds the overflow into
  the body. `REMOTE_CONTROL_ALLOW_LONG_SUBJECT=true` skips this one check.
- A bare `#NNN`. GitHub resolves it against this repository, which is almost
  never what it means. Write `khai-slop-labs/remote-control-pnpm#123`,
  `owner/repo#123`, or the full URL.
- A bare `@handle`. GitHub turns it into a mention, and every rebase that
  carries the commit mentions them again. Wrap it in backticks.

`commit-msg` runs them as a commit is written and `pre-push` runs them again over
every commit a push would send, because a rebase, a cherry-pick, an amend, a
clone that never installed the hooks and `git commit --no-verify` all write
messages the first hook never sees. Fix what either one reports; do not pass
`--no-verify`.

A fifth check runs ahead of these four and is described under "Never publish a
credential" above.

### Prose

Do not write a sentence that restates the line beneath it. A module's docstring
says what the module is for and what goes wrong without it; a function's says its
contract. Neither narrates its body. Where a comment exists, it is because the
reason for the code is not in the code: a hidden invariant, a workaround, a
deliberate exception to the pattern around it.
