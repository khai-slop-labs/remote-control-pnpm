"""The workflow files held to the properties the README claims of them.

These are the claims a reader cannot check by reading one file: that the set of
workflows and the set of capabilities are the same set, that no workflow lets a
dispatch input reach a shell, and that none of them asks for a permission it
does not use. A new capability added to the Python and left out of the
workflows, or the other way round, fails here.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from advisory import COMMANDS
from lib.layout import repository_root, workflows
from lib.sealed import SEALS_INPUT

CAPABILITY_PREFIX = "advisory-"
REPOSITORY = "khai-slop-labs/remote-control-pnpm"
GUARD = f"if: github.repository == '{REPOSITORY}'"
SECRET = "secrets.PNPM_ADVISORY_TOKEN"
ACTION = Path(".github/actions/capability/action.yaml")
EXPRESSION = "${{ inputs."
UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def capability_files() -> list[Path]:
    return [path for path in workflows() if path.name.startswith(CAPABILITY_PREFIX)]


def command_of(path: Path) -> str:
    return path.name.removeprefix(CAPABILITY_PREFIX).removesuffix(".yaml")


def permissions_block(text: str) -> list[str]:
    """The indented lines under the top-level `permissions:` key."""
    lines = text.split("\n")
    start = lines.index("permissions:")
    block: list[str] = []
    for line in lines[start + 1 :]:
        if line and not line.startswith((" ", "\t")):
            break
        if line.strip():
            block.append(line.strip())
    return block


def is_environment_assignment(line: str) -> bool:
    """Whether the line gives an expression a name rather than running it."""
    name, separator, _ = line.strip().partition(": ")
    return bool(separator) and bool(name) and all(character in UPPER for character in name)


class OneWorkflowPerCapability(unittest.TestCase):
    def test_every_capability_has_a_workflow_and_every_workflow_a_capability(self) -> None:
        self.assertEqual({command_of(path) for path in capability_files()}, set(COMMANDS))

    def test_there_is_at_least_one(self) -> None:
        self.assertTrue(capability_files())


class EveryCapabilityWorkflow(unittest.TestCase):
    def test_refuses_to_run_outside_the_control_repository(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertIn(GUARD, path.read_text())

    def test_asks_for_no_permission_beyond_reading_the_code(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertEqual(permissions_block(path.read_text()), ["contents: read"])

    def test_reads_the_token_from_the_one_secret(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertIn(SECRET, path.read_text())

    def test_gives_every_dispatch_input_a_name_instead_of_running_it(self) -> None:
        for path in [*capability_files(), repository_root() / ACTION]:
            for number, line in enumerate(path.read_text().split("\n"), start=1):
                if EXPRESSION in line:
                    with self.subTest(workflow=path.name, line=number):
                        self.assertTrue(is_environment_assignment(line), line.strip())

    def test_performs_its_capability_through_the_one_shared_action(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                text = path.read_text()
                self.assertIn("uses: ./.github/actions/capability", text)
                self.assertIn(f"command: {command_of(path)}", text)

    def test_runs_no_shell_of_its_own(self) -> None:
        """Every line of shell is in the one action, where it is reviewed once."""
        for path in capability_files():
            for number, line in enumerate(path.read_text().split("\n"), start=1):
                with self.subTest(workflow=path.name, line=number):
                    self.assertFalse(line.strip().startswith("run:"), line.strip())


class NoWorkflowReachesAStateByAFieldOfItsOwn(unittest.TestCase):
    """A state is reached through the capability named for it, and no other way.

    What a write may carry is decided by `lib.advisories.WRITABLE`, which
    `tests/test_advisories.py` holds. What this pins is the other half: that no
    workflow reaches that decision by a route of its own, because every one of
    them hands its fields over whole in `RC_FIELDS` and runs no shell.
    """

    def test_a_write_hands_its_fields_over_whole_and_names_them_nowhere_else(self) -> None:
        for path in capability_files():
            text = path.read_text()
            if "RC_FIELDS" not in text:
                continue
            with self.subTest(workflow=path.name):
                self.assertIn("RC_FIELDS: ${{ inputs.fields }}", text)
                self.assertEqual(text.count("RC_FIELDS"), 1)


ENTRY_POINT = 'run: python3 tools/advisory.py "$RC_COMMAND"'

ACTION_COMMANDS = ["run: pip install --require-hashes -r tools/requirements.txt", ENTRY_POINT]
"""Every command the shared action runs, in order.

The shell is held to this list rather than to a count of it. What makes these
reviewable without a typechecker is that each is one fixed command carrying no
dispatch input, which a count would not say.
"""


class TheSharedAction(unittest.TestCase):
    """The shell in this repository is in this file, and is this list.

    Everything the step used to do in shell is in `lib/result.py`, under mypy
    and `tests/test_result.py`. What is left is the install the capability's
    imports need and the entry point itself.
    """

    def test_it_runs_those_commands_and_no_others(self) -> None:
        self.assertEqual(_run_lines(), ACTION_COMMANDS)

    def test_it_holds_none_of_the_shell_that_had_to_stay_as_written(self) -> None:
        text = (repository_root() / ACTION).read_text()
        body = text.split("runs:", 1)[1]
        for construct in ("set -", "if [", "exit ", "$(", "tail ", "cat "):
            with self.subTest(construct=construct):
                self.assertNotIn(construct, body)

    def test_the_artifact_is_the_file_the_capability_was_told_to_write(self) -> None:
        text = (repository_root() / ACTION).read_text()
        self.assertEqual(_value(text, "RC_RESULT:"), _value(text, "path:"))


def capability_step() -> list[str]:
    """The lines of the action's step that runs the entry point.

    A step runs until the next one, so this ends at the following `- ` at the
    same indentation, or at the end of the file for the last step.
    """
    lines = (repository_root() / ACTION).read_text().split("\n")
    start = next(number for number, line in enumerate(lines) if CAPABILITY_STEP in line)
    indent = len(lines[start]) - len(lines[start].lstrip())
    for number in range(start + 1, len(lines)):
        line = lines[number]
        if line.strip().startswith("- ") and len(line) - len(line.lstrip()) == indent:
            return lines[start:number]
    return lines[start:]


def _run_lines() -> list[str]:
    """Every `run:` line of the shared action, stripped."""
    lines = (repository_root() / ACTION).read_text().split("\n")
    return [line.strip() for line in lines if line.strip().startswith("run:")]


def _value(text: str, key: str) -> str:
    """The one value given for `key`, which has to be given exactly once."""
    found = [line.strip().removeprefix(key).strip() for line in text.split("\n") if line.strip().startswith(key)]
    if len(found) != 1:
        raise AssertionError(f"{key} appears {len(found)} times in the shared action")
    return found[0]


RUNTIME_LOCK = Path("tools/requirements.txt")
DEV_LOCK = Path("tools/requirements-dev.txt")
LOCKS = (RUNTIME_LOCK, DEV_LOCK)
TEST_WORKFLOW = Path(".github/workflows/test.yaml")
CHECKERS = ("mypy", "ruff")
HASH_FLAG = "--require-hashes"
HASH_PREFIX = "--hash=sha256:"
INTERPRETER = "3.12"


def requirements_in(lock: Path) -> list[str]:
    """The lines of a lock that name a package, without its hashes or its header.

    A hash is indented under the requirement it belongs to and the header is
    commented, so a line starting with anything else names a package.
    """
    lines = (repository_root() / lock).read_text().split("\n")
    return [line for line in lines if line and not line.startswith((" ", "#"))]


class WhatTheJobHoldingTheTokenInstalls(unittest.TestCase):
    """It installs what the capability imports, by hash, and nothing that checks it.

    A run reached the entry point without `cryptography` once and failed at the
    import with the token already in hand, which is why the install is pinned
    here rather than left to whoever reads the action. Pinning that one package
    left `cffi` and `pycparser` to arrive from whatever PyPI served that minute,
    which is why the whole tree is locked and every hash is checked.
    """

    def test_the_action_installs_the_runtime_lock_by_hash(self) -> None:
        self.assertIn(f"run: pip install {HASH_FLAG} -r {RUNTIME_LOCK}", _run_lines())

    def test_the_checks_install_their_own_lock_by_hash(self) -> None:
        text = (repository_root() / TEST_WORKFLOW).read_text()
        self.assertIn(f"pip install {HASH_FLAG} -r {DEV_LOCK}", text)

    def test_the_runtime_lock_names_no_checker(self) -> None:
        text = (repository_root() / RUNTIME_LOCK).read_text()
        for checker in CHECKERS:
            with self.subTest(checker=checker):
                self.assertNotIn(checker, text)

    def test_the_checkers_are_asked_for_separately(self) -> None:
        text = (repository_root() / DEV_LOCK).read_text()
        for checker in CHECKERS:
            with self.subTest(checker=checker):
                self.assertIn(checker, text)

    def test_every_requirement_names_one_version(self) -> None:
        for lock in LOCKS:
            for requirement in requirements_in(lock):
                with self.subTest(lock=lock.name, requirement=requirement):
                    self.assertIn("==", requirement)

    def test_every_requirement_carries_a_hash(self) -> None:
        """`--require-hashes` refuses a whole file for one missing hash, saying little."""
        for lock in LOCKS:
            hashed: set[str] = set()
            named: str | None = None
            for line in (repository_root() / lock).read_text().split("\n"):
                if line and not line.startswith((" ", "#")):
                    named = line
                elif HASH_PREFIX in line and named is not None:
                    hashed.add(named)
            for requirement in requirements_in(lock):
                with self.subTest(lock=lock.name, requirement=requirement):
                    self.assertIn(requirement, hashed)

    def test_each_lock_holds_what_its_input_asked_for(self) -> None:
        """An edited `.in` that nobody recompiled would otherwise pass every check."""
        for lock in LOCKS:
            asked = (repository_root() / lock.with_suffix(".in")).read_text()
            locked = (repository_root() / lock).read_text()
            for line in asked.split("\n"):
                if not line.strip() or line.startswith(("#", "-r ")):
                    continue
                with self.subTest(lock=lock.name, requirement=line.strip()):
                    self.assertIn(line.strip(), locked)

    def test_each_lock_was_compiled_rather_than_written(self) -> None:
        """A hand-edited lock is one whose hashes nobody generated."""
        for lock in LOCKS:
            with self.subTest(lock=lock.name):
                self.assertIn("autogenerated", (repository_root() / lock).read_text())

    def test_the_locks_are_compiled_for_the_interpreter_the_workflows_set(self) -> None:
        """A lock resolved for another version can name a dependency this one lacks."""
        recipe = (repository_root() / "justfile").read_text()
        self.assertIn(f"--python-version {INTERPRETER}", recipe)
        for workflow in (ACTION, TEST_WORKFLOW):
            with self.subTest(workflow=workflow.name):
                self.assertIn(f"python-version: '{INTERPRETER}'", (repository_root() / workflow).read_text())


RECIPE = Path("justfile")
ROTATION_RECIPE = "keygen-venv"


class WhatTheRecipeListingShows(unittest.TestCase):
    """Each recipe is described by one line, because one line is all that is shown.

    `just --list` prints the *last* comment line above a recipe and nothing else,
    so a paragraph leaves its first lines invisible and its last line reading as a
    fragment. Two recipes had exactly that. A reason too long for one line belongs
    in the guide or the README, where it is read in full.
    """

    def test_no_recipe_is_described_by_more_than_one_line(self) -> None:
        lines = (repository_root() / RECIPE).read_text().split("\n")
        for number, line in enumerate(lines):
            if not _is_recipe_header(line):
                continue
            above = 0
            while number - above - 1 >= 0 and lines[number - above - 1].startswith("#"):
                above += 1
            with self.subTest(recipe=line.split(":")[0], comment_lines=above):
                self.assertLessEqual(above, 1, f"{line.split(':')[0]} carries {above} comment lines")

    def test_every_recipe_carries_one(self) -> None:
        """An undescribed recipe is listed with nothing beside it."""
        lines = (repository_root() / RECIPE).read_text().split("\n")
        for number, line in enumerate(lines):
            if not _is_recipe_header(line):
                continue
            with self.subTest(recipe=line.split(":")[0]):
                self.assertTrue(number > 0 and lines[number - 1].startswith("#"), line)


def _is_recipe_header(line: str) -> bool:
    """Whether this line opens a recipe, rather than setting or assigning something."""
    if not line or line.startswith((" ", "\t", "#", "set ")) or ":=" in line:
        return False
    return ":" in line


class WhatARotationInstalls(unittest.TestCase):
    """Generating a key installs the same bytes a capability run does, and keeps nothing.

    A rotation happens on a machine that may have no `cryptography`, and the easy
    form of it — `pip install cryptography` — would put whatever PyPI served that
    minute beside the key being generated, on the owner's own machine. So the
    recipe installs the runtime lock by hash, into a virtual environment it
    removes again.
    """

    def test_there_is_a_recipe_for_it(self) -> None:
        self.assertIn(f"{ROTATION_RECIPE} out=", (repository_root() / RECIPE).read_text())

    def test_it_installs_the_runtime_lock_by_hash(self) -> None:
        self.assertIn(f"{HASH_FLAG} -r {RUNTIME_LOCK}", (repository_root() / RECIPE).read_text())

    def test_it_removes_what_it_built_even_where_a_step_fails(self) -> None:
        """Without the trap, a refusal leaves a `cryptography` install behind."""
        recipe = (repository_root() / RECIPE).read_text()
        self.assertIn("trap 'rm -rf", recipe)


SEALING = frozenset({"list", "get", "draft-create", "draft-update", "close"})
"""The capabilities whose result can carry an embargoed advisory's fields.

Every capability outside this set carries no recipient input, because no result
of theirs can hold those fields: `request-cve` is refused unless the advisory is
published, `publish` reports one it has just made public, `fork-create` reports
a fork's location rather than an advisory, and `comment-create` reports a
comment's identifier and location rather than either the advisory or the body.
"""

RECIPIENT_INPUT = "recipient:"
RECIPIENT_ENVIRONMENT = "RC_RECIPIENT: ${{ inputs.recipient }}"


class TheRecipientKey(unittest.TestCase):
    def test_every_capability_that_can_seal_takes_one(self) -> None:
        for path in capability_files():
            command = command_of(path)
            with self.subTest(capability=command):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(RECIPIENT_INPUT in text, command in SEALING)

    def test_no_other_capability_takes_one(self) -> None:
        """An input a capability ignores would read as sealing that does not happen."""
        for path in capability_files():
            command = command_of(path)
            if command in SEALING:
                continue
            with self.subTest(capability=command):
                self.assertNotIn("RC_RECIPIENT", path.read_text(encoding="utf-8"))

    def test_it_reaches_the_capability_under_the_name_the_entry_point_reads(self) -> None:
        for path in capability_files():
            if command_of(path) not in SEALING:
                continue
            with self.subTest(capability=command_of(path)):
                self.assertIn(RECIPIENT_ENVIRONMENT, path.read_text(encoding="utf-8"))

    def test_the_sealing_capabilities_are_ones_this_remote_control_has(self) -> None:
        self.assertTrue(SEALING <= set(COMMANDS))

    def test_it_is_not_required_so_a_dispatch_may_leave_it_out(self) -> None:
        """Without a key the result is cut, which is a usable answer, not an error."""
        for path in capability_files():
            if command_of(path) not in SEALING:
                continue
            lines = path.read_text(encoding="utf-8").split("\n")
            start = lines.index(f"      {RECIPIENT_INPUT}")
            with self.subTest(capability=command_of(path)):
                self.assertIn("        required: false", lines[start : start + 4])


CONFIRMING = frozenset({"publish"})
"""The capabilities whose form asks for the advisory's identifier twice.

Publishing cannot be taken back, and one field holding a mistyped or mispasted
identifier publishes whichever advisory that identifier names. The second field
is what makes the target deliberate rather than whatever the first happened to
hold.
"""

CONFIRMATION_INPUT = "confirm:"
CONFIRMATION_ENVIRONMENT = "RC_CONFIRM: ${{ inputs.confirm }}"


class TheConfirmationPublishingAsksFor(unittest.TestCase):
    def test_every_capability_that_cannot_be_taken_back_asks_for_one(self) -> None:
        for path in capability_files():
            command = command_of(path)
            with self.subTest(capability=command):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(CONFIRMATION_INPUT in text, command in CONFIRMING)

    def test_it_reaches_the_capability_from_a_field_of_its_own(self) -> None:
        """Wired to the identifier's own field, a confirmation would match every time.

        That is the one mistake the capability itself cannot catch: it compares
        the two values it is given, and two copies of one field are equal
        whatever was typed.
        """
        for path in capability_files():
            if command_of(path) not in CONFIRMING:
                continue
            with self.subTest(capability=command_of(path)):
                self.assertIn(CONFIRMATION_ENVIRONMENT, path.read_text(encoding="utf-8"))

    def test_it_is_required_so_a_dispatch_cannot_leave_it_out(self) -> None:
        """Left out, the capability faults with the token already in hand."""
        for path in capability_files():
            if command_of(path) not in CONFIRMING:
                continue
            lines = path.read_text(encoding="utf-8").split("\n")
            start = lines.index(f"      {CONFIRMATION_INPUT}")
            with self.subTest(capability=command_of(path)):
                self.assertIn("        required: true", lines[start : start + 4])

    def test_the_confirming_capabilities_are_ones_this_remote_control_has(self) -> None:
        self.assertTrue(CONFIRMING <= set(COMMANDS))


COMMENTING = frozenset({"comment-create"})
"""The capabilities that carry text a dispatcher typed.

A dispatch input is echoed into the run's log, and this repository is public, so
the body is disclosed by the act of dispatching it whatever state the advisory
is in. The input's own description is where a dispatcher meets that, which is
why these tests hold the description and not only the wiring.
"""

BODY_INPUT = "body:"
BODY_ENVIRONMENT = "RC_BODY: ${{ inputs.body }}"
BODY_DESCRIPTION = "description: 'The comment. In the clear this public run log holds it; seal it with tools/seal.py'"
"""The warning a dispatcher reads, held word for word rather than by a keyword.

A check for one word is not a check for the warning. A description reading
"nothing here is made public" holds the word `public` and says the opposite, and
it passed this test until the mutation that keeps the word was tried. What a
dispatcher is warned of is decided by the sentence, so the sentence is what this
pins. Rewording it fails here on purpose: the wording is the safeguard, and this
is where changing it is a decision rather than a tidy-up.
"""


class TheBodyACommentCarries(unittest.TestCase):
    def test_only_a_commenting_capability_asks_for_one(self) -> None:
        for path in capability_files():
            command = command_of(path)
            with self.subTest(capability=command):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(BODY_INPUT in text, command in COMMENTING)

    def test_it_reaches_the_capability_from_a_field_of_its_own(self) -> None:
        """Wired to another input, the comment would carry whatever that field held."""
        for path in capability_files():
            if command_of(path) not in COMMENTING:
                continue
            with self.subTest(capability=command_of(path)):
                self.assertIn(BODY_ENVIRONMENT, path.read_text(encoding="utf-8"))

    def test_it_is_named_once_so_there_is_one_route_in(self) -> None:
        for path in capability_files():
            if command_of(path) not in COMMENTING:
                continue
            with self.subTest(capability=command_of(path)):
                self.assertEqual(path.read_text(encoding="utf-8").count("RC_BODY"), 1)

    def test_it_is_required_so_a_dispatch_cannot_leave_it_out(self) -> None:
        for path in capability_files():
            if command_of(path) not in COMMENTING:
                continue
            lines = path.read_text(encoding="utf-8").split("\n")
            start = lines.index(f"      {BODY_INPUT}")
            with self.subTest(capability=command_of(path)):
                self.assertIn("        required: true", lines[start : start + 4])

    def test_its_description_says_the_body_is_disclosed_by_dispatching_it(self) -> None:
        """The one place a dispatcher reads it is the form they are typing into."""
        for path in capability_files():
            if command_of(path) not in COMMENTING:
                continue
            lines = path.read_text(encoding="utf-8").split("\n")
            start = lines.index(f"      {BODY_INPUT}")
            described = [line.strip() for line in lines[start : start + 4] if "description:" in line]
            with self.subTest(capability=command_of(path)):
                self.assertEqual(described, [BODY_DESCRIPTION])

    def test_no_capability_that_carries_one_also_seals(self) -> None:
        """A recipient key beside a body would read as sealing the body, which nothing does."""
        self.assertEqual(COMMENTING & SEALING, frozenset())

    def test_the_commenting_capabilities_are_ones_this_remote_control_has(self) -> None:
        self.assertTrue(COMMENTING <= set(COMMANDS))


CONTROL_SECRET = "secrets.RC_CONTROL_KEY"
CONTROL_VARIABLE = "RC_CONTROL_KEY"
CONTROL_HANDOVER = f"control_key: ${{{{ {CONTROL_SECRET} }}}}"
CONTROL_WORKFLOW = Path(".github/workflows/control-key.yaml")
SEALED_DESCRIPTIONS = {
    "comment-create": "seal it with tools/seal.py",
    "draft-create": "seal it with tools/seal.py",
    "draft-update": "seal it with tools/seal.py",
}


class TheKeyThatOpensASealedInput(unittest.TestCase):
    """Only the capabilities whose input can be embargoed are given one.

    A capability addressed by an identifier and a state carries nothing worth
    sealing, so it is handed no key that decrypts. The control holding a
    decrypting key at all is the change this makes to what the control is, and
    confining it to three capabilities is what keeps that change as small as the
    purpose allows.
    """

    def test_only_a_capability_that_takes_a_sealed_input_is_given_one(self) -> None:
        for path in capability_files():
            command = command_of(path)
            with self.subTest(capability=command):
                self.assertEqual(CONTROL_HANDOVER in path.read_text(), command in SEALS_INPUT)

    def test_each_of_those_reads_it_from_the_one_secret(self) -> None:
        for path in capability_files():
            if command_of(path) not in SEALS_INPUT:
                continue
            with self.subTest(capability=command_of(path)):
                self.assertEqual(path.read_text().count(CONTROL_SECRET), 1)

    def test_no_workflow_sets_it_as_an_environment_variable_of_its_own(self) -> None:
        """A job's `env:` reaches every step, and the other steps are third-party.

        The secret and the variable the capability reads share a name, so this
        asks the precise question rather than whether the name appears: a
        workflow hands the secret over under `with:`, and the one place it
        becomes an environment variable is the action's own step.
        """
        for path in capability_files():
            for number, line in enumerate(path.read_text().split("\n"), start=1):
                if line.strip().startswith(f"{CONTROL_VARIABLE}:"):
                    with self.subTest(workflow=path.name, line=number):
                        self.fail(f"{path.name}:{number} sets {CONTROL_VARIABLE} for every step of the job")

    def test_the_action_names_it_once_on_the_step_that_runs_the_entry_point(self) -> None:
        whole = (repository_root() / ACTION).read_text()
        self.assertEqual(whole.count(CONTROL_VARIABLE), 1)
        self.assertEqual(len([line for line in capability_step() if CONTROL_VARIABLE in line]), 1)

    def test_the_sealing_capabilities_are_ones_this_remote_control_has(self) -> None:
        self.assertTrue(SEALS_INPUT <= set(COMMANDS))

    def test_each_of_their_inputs_says_it_can_be_sealed(self) -> None:
        """A dispatcher reads this where they are typing, which is the only place."""
        for path in capability_files():
            command = command_of(path)
            if command not in SEALS_INPUT:
                continue
            with self.subTest(capability=command):
                self.assertIn(SEALED_DESCRIPTIONS[command], path.read_text())


class TheWorkflowThatPublishesTheControlKey(unittest.TestCase):
    """It prints the half that encrypts, and is not a capability.

    It makes no request to GitHub and acts on no advisory, so it is named outside
    the `advisory-` set on purpose and is given no advisory token. A capability
    workflow must carry that token, and handing it to a job whose whole purpose
    is printing a key would be a route in that nothing needs.
    """

    def test_it_is_not_one_of_the_capabilities(self) -> None:
        self.assertNotIn(CONTROL_WORKFLOW.name, [path.name for path in capability_files()])

    def test_it_exists_because_the_public_half_has_to_reach_a_dispatcher(self) -> None:
        self.assertTrue((repository_root() / CONTROL_WORKFLOW).is_file())

    def test_it_refuses_to_run_outside_the_control_repository(self) -> None:
        self.assertIn(GUARD, (repository_root() / CONTROL_WORKFLOW).read_text())

    def test_it_asks_for_no_permission_beyond_reading_the_code(self) -> None:
        self.assertEqual(permissions_block((repository_root() / CONTROL_WORKFLOW).read_text()), ["contents: read"])

    def test_it_is_given_no_advisory_token(self) -> None:
        self.assertNotIn(SECRET, (repository_root() / CONTROL_WORKFLOW).read_text())

    def test_it_reads_the_control_key_from_the_one_secret(self) -> None:
        self.assertEqual((repository_root() / CONTROL_WORKFLOW).read_text().count(CONTROL_SECRET), 1)


TOKEN_VARIABLE = "RC_TOKEN"
HANDOVER = f"token: ${{{{ {SECRET} }}}}"
CAPABILITY_STEP = "- name: Run the capability"


class WhereTheTokenReaches(unittest.TestCase):
    """The token is set on the one step that spends it, and nowhere wider.

    A value in a job's `env:` is in the environment of every step of that job,
    and the other steps are third-party actions. A classic token's scopes are
    not per-repository, so one read out of a job's environment reaches every
    repository its owner can, which is the reach the capabilities themselves
    are built not to have.
    """

    def test_no_workflow_puts_it_in_the_environment_of_its_whole_job(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertNotIn(TOKEN_VARIABLE, path.read_text())

    def test_every_workflow_hands_it_to_the_shared_action_instead(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertIn(HANDOVER, path.read_text())

    def test_the_secret_is_named_once_so_there_is_one_route_in(self) -> None:
        for path in capability_files():
            with self.subTest(workflow=path.name):
                self.assertEqual(path.read_text().count(SECRET), 1)

    def test_the_action_names_it_once(self) -> None:
        self.assertEqual((repository_root() / ACTION).read_text().count(TOKEN_VARIABLE), 1)

    def test_that_one_place_is_the_step_that_runs_the_entry_point(self) -> None:
        step = capability_step()
        self.assertEqual(len([line for line in step if TOKEN_VARIABLE in line]), 1)
        self.assertIn(ENTRY_POINT, [line.strip() for line in step])

    def test_no_other_step_of_the_action_is_given_it(self) -> None:
        """The interpreter, the install and the upload each hold a step of their own."""
        whole = (repository_root() / ACTION).read_text().split("\n")
        for line in [one for one in whole if one not in capability_step()]:
            with self.subTest(line=line.strip()):
                self.assertNotIn(TOKEN_VARIABLE, line)
