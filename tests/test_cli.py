"""The entry point the workflows call, and what it reads from the environment."""

from __future__ import annotations

import unittest
from unittest import mock

import advisory
from lib import keypair
from lib.errors import Fault, Refused
from lib.target import DEFAULT

ENVIRONMENT = {
    advisory.TOKEN: "a-token",
    advisory.CONTROL_PRIVATE: "false",
}


class Commands(unittest.TestCase):
    def test_the_capabilities_are_the_ones_the_readme_documents(self) -> None:
        self.assertEqual(
            set(advisory.COMMANDS),
            {"list", "get", "draft-create", "draft-update", "close", "request-cve", "fork-create"},
        )

    def test_no_argument_is_a_fault_rather_than_a_default_capability(self) -> None:
        self.assertEqual(advisory.main([]), advisory.FAULT)

    def test_an_unknown_capability_is_a_fault(self) -> None:
        self.assertEqual(advisory.main(["publish"]), advisory.FAULT)

    def test_two_arguments_are_a_fault_because_one_capability_runs_at_a_time(self) -> None:
        self.assertEqual(advisory.main(["list", "get"]), advisory.FAULT)


class Settings(unittest.TestCase):
    def test_no_repository_named_is_the_pinned_default(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertEqual(advisory.capabilities().repository, DEFAULT)

    def test_the_flag_decides_what_may_be_said_about_an_embargoed_advisory(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.CONTROL_PRIVATE: "true"}, clear=True):
            self.assertIs(advisory.capabilities().control_is_private, True)

    def test_a_missing_token_is_the_workflow_s_fault(self) -> None:
        with mock.patch.dict("os.environ", {advisory.CONTROL_PRIVATE: "false"}, clear=True):
            with self.assertRaises(Fault):
                advisory.capabilities()

    def test_a_repository_this_remote_control_does_not_serve_is_refused(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.REPOSITORY: "attacker/repo"}, clear=True):
            with self.assertRaises(Refused):
                advisory.capabilities()


class Recipient(unittest.TestCase):
    def test_no_key_named_is_no_recipient_rather_than_a_refusal(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertIsNone(advisory.capabilities().recipient)

    def test_a_generated_key_is_read(self) -> None:
        named = {**ENVIRONMENT, advisory.RECIPIENT: keypair.generate().public_key}
        with mock.patch.dict("os.environ", named, clear=True):
            self.assertIsNotNone(advisory.capabilities().recipient)

    def test_a_key_that_was_not_generated_is_refused_before_any_request(self) -> None:
        """So a weak key stops the run rather than sealing a result to it."""
        named = {**ENVIRONMENT, advisory.RECIPIENT: "rcpk1" + "A" * 1622}
        with mock.patch.dict("os.environ", named, clear=True):
            with self.assertRaises(Refused):
                advisory.capabilities()


class Fields(unittest.TestCase):
    def test_a_json_object_is_read(self) -> None:
        with mock.patch.dict("os.environ", {advisory.FIELDS: '{"summary": "a summary"}'}):
            self.assertEqual(advisory._fields(), {"summary": "a summary"})

    def test_text_that_is_not_json_is_refused(self) -> None:
        with mock.patch.dict("os.environ", {advisory.FIELDS: "summary=a summary"}):
            with self.assertRaises(Refused):
                advisory._fields()

    def test_json_that_is_not_an_object_is_refused(self) -> None:
        for text in ("[]", '"a summary"', "3", "null"):
            with self.subTest(text=text), mock.patch.dict("os.environ", {advisory.FIELDS: text}):
                with self.assertRaises(Refused):
                    advisory._fields()


class Reporting(unittest.TestCase):
    def test_a_refusal_exits_one_so_the_workflow_can_tell_it_from_a_fault(self) -> None:
        with mock.patch.dict("os.environ", {**ENVIRONMENT, advisory.GHSA: "not-an-identifier"}, clear=True):
            self.assertEqual(advisory.main(["get"]), advisory.REFUSED)

    def test_a_capability_the_workflow_under_prepared_exits_three(self) -> None:
        with mock.patch.dict("os.environ", ENVIRONMENT, clear=True):
            self.assertEqual(advisory.main(["get"]), advisory.FAULT)
