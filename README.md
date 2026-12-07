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

| Workflow                                                                      | Does                                                 | Refuses                                                           |
| ----------------------------------------------------------------------------- | ---------------------------------------------------- | ----------------------------------------------------------------- |
| [`advisory-list`](.github/workflows/advisory-list.yaml)                       | Lists the advisories, in a state or in all of them   |                                                                   |
| [`advisory-get`](.github/workflows/advisory-get.yaml)                         | Reads one advisory                                   |                                                                   |
| [`advisory-draft-create`](.github/workflows/advisory-draft-create.yaml)       | Creates an advisory in draft, which stays private    | A payload carrying a state, or any field outside the writable set  |
| [`advisory-draft-update`](.github/workflows/advisory-draft-update.yaml)       | Changes the text of an advisory that is not published | The same payloads, and any write to a published advisory          |
| [`advisory-close`](.github/workflows/advisory-close.yaml)                     | Closes an advisory, which is how a report is declined | A published advisory                                              |
| [`advisory-request-cve`](.github/workflows/advisory-request-cve.yaml)         | Asks GitHub for a CVE                                | An advisory that is not published yet                             |
| [`advisory-fork-create`](.github/workflows/advisory-fork-create.yaml)         | Starts the advisory's temporary private fork, or reports the one it has | Nothing: the fork is private, so starting one discloses nothing    |

`advisory-fork-create` is the button on the advisory page, which starts the
private fork a fix is written in before the advisory is published. It reads the
advisory before it asks for one, because GitHub documents no answer for a second
request: the statuses listed for that endpoint are 400, 403, 404 and 422, and
none of them is named for a fork that already exists. So the capability doubles
as the way to find the fork of an advisory that has one.

GitHub grants fork creation by **role**, not by token permission: a repository
administrator, an organization owner, a security manager, a custom role that
manages security advisories, or the reporter while they are a collaborator on the
advisory. A run that answers 403 is saying the token's user holds none of those
on `pnpm/pnpm`, and no permission added to the token will change it.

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

Any other advisory is cut to its identifier, its state, its timestamps and its
page, and the run says that it cut it.

A temporary private fork is reported from either mode. No field of one names the
defect, its name holds only the identifier, which the cut mode shows anyway, and
the fork itself is private. Cutting it would leave the capability useless in the
mode this repository is in.
[`tools/lib/redaction.py`](tools/lib/redaction.py) is the whole rule and
[`tests/test_redaction.py`](tests/test_redaction.py) is the whole decision.

> [!IMPORTANT]
> This repository is public, so every capability runs in the cut mode. Make it
> private to let an agent read a report's text through it.

## Setting it up

1. Create a fine-grained personal access token whose only repository permission
   is **Repository security advisories: Read and write**, on `pnpm/pnpm` alone.
   Give it no other permission and no other repository.
2. Save it here as the secret `PNPM_ADVISORY_TOKEN`, under Settings, Secrets and
   variables, Actions.
3. Decide whether this repository is private, per the section above.

The token can publish. That is GitHub's permission model: read and write is one
permission, and publishing is a write. What stops a publish is this repository,
not the token, which is why the token belongs in no other place than this one.

## Driving it

Every capability is a `workflow_dispatch`, so an agent needs only `actions: write`
on this repository and nothing at all on `pnpm/pnpm`:

```bash
gh api -X POST repos/khai-slop-labs/remote-control-pnpm/actions/workflows/advisory-list.yaml/dispatches \
  -f ref=master -f 'inputs[state]=triage'
```

The run's result is JSON, written to the job summary and uploaded as the `result`
artifact. [`AGENTS.md`](AGENTS.md) is the agent-facing procedure: how to find the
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

## Development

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
AWS access key identifier, a PEM private key header, and a credential inside a
URL, which is the shape a git remote cloned with a token has. A prefix alone is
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
