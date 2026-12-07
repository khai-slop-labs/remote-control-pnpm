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
from lib.result import SENTINEL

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


class NothingPublishes(unittest.TestCase):
    """No workflow offers publishing, and none can smuggle it in as a field.

    What a write may carry is decided by `lib.advisories.WRITABLE`, which
    `tests/test_advisories.py` holds. What these pin is the other half: that no
    workflow reaches that decision by a route of its own, because every one of
    them hands its fields over whole in `RC_FIELDS` and runs no shell.
    """

    def test_no_capability_is_named_for_publishing(self) -> None:
        for name in COMMANDS:
            with self.subTest(command=name):
                self.assertNotIn("publish", name)

    def test_a_write_hands_its_fields_over_whole_and_names_them_nowhere_else(self) -> None:
        for path in capability_files():
            text = path.read_text()
            if "RC_FIELDS" not in text:
                continue
            with self.subTest(workflow=path.name):
                self.assertIn("RC_FIELDS: ${{ inputs.fields }}", text)
                self.assertEqual(text.count("RC_FIELDS"), 1)


class TheSharedAction(unittest.TestCase):
    def test_checks_for_the_fixed_last_line_the_capability_writes(self) -> None:
        self.assertIn(SENTINEL, (repository_root() / ACTION).read_text())

    def test_switches_workflow_commands_off_around_an_advisory_it_prints(self) -> None:
        self.assertIn("::stop-commands::", (repository_root() / ACTION).read_text())
