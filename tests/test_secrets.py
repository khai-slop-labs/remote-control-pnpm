"""Finding a credential before a push publishes it.

Every credential here is assembled rather than written, so that this file holds
no literal a scan would find. `pre-push` scans each commit's patch, so a fixture
written out whole would make its own commit unpushable.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from lib import keypair, keyprefix
from lib.secrets import PREFIXED, findings, report

BODY = "A1b2C3d4E5f6G7h8I9j0"
"""Twenty secret-shaped characters, which no prefix of their own would match."""

DASHES = "-" * 5


def credential(prefix: str, length: int = len(BODY)) -> str:
    return prefix + (BODY * 5)[:length]


class Prefixed(unittest.TestCase):
    def test_every_kind_is_found(self) -> None:
        for kind in PREFIXED:
            with self.subTest(kind=kind.name):
                found = findings(credential(kind.prefix, kind.minimum))
                self.assertEqual([one.kind for one in found], [kind.name])

    def test_a_prefix_on_its_own_is_not_a_finding(self) -> None:
        for kind in PREFIXED:
            with self.subTest(kind=kind.name):
                self.assertEqual(findings(f"the token starts {kind.prefix} and runs on"), [])

    def test_a_run_one_character_short_is_not_a_finding(self) -> None:
        for kind in PREFIXED:
            with self.subTest(kind=kind.name):
                self.assertEqual(findings(credential(kind.prefix, kind.minimum - 1)), [])

    def test_found_in_the_middle_of_a_sentence(self) -> None:
        self.assertEqual(len(findings(f"I set it to {credential('ghp_')} by mistake")), 1)

    def test_found_inside_a_diff_line(self) -> None:
        self.assertEqual(len(findings(f"+RC_TOKEN={credential('ghs_')}")), 1)

    def test_backticks_are_not_an_escape(self) -> None:
        self.assertEqual(len(findings(f"`{credential('ghp_')}`")), 1)

    def test_this_repository_s_own_prose_about_the_prefixes_passes(self) -> None:
        prose = "GitHub's tokens start ghp_, gho_, ghu_, ghs_, ghr_ or github_pat_, and npm_ is npm's."
        self.assertEqual(findings(prose), [])


class PrivateKeys(unittest.TestCase):
    def test_a_pem_header_is_found_whatever_algorithm_it_names(self) -> None:
        for algorithm in ("RSA", "OPENSSH", "EC", ""):
            with self.subTest(algorithm=algorithm):
                header = f"{DASHES}BEGIN {algorithm} PRIVATE KEY{DASHES}".replace("  ", " ")
                self.assertEqual([one.kind for one in findings(header)], ["a private key"])

    def test_an_opening_that_names_something_else_is_not_a_finding(self) -> None:
        self.assertEqual(findings(f"{DASHES}BEGIN CERTIFICATE{DASHES}"), [])

    def test_the_two_halves_apart_in_source_are_not_a_header(self) -> None:
        """`lib/secrets.py` defines them on two lines, and matched itself once."""
        source = Path(__file__).resolve().parents[1] / "tools" / "lib" / "secrets.py"
        self.assertEqual(findings(source.read_text(encoding="utf-8")), [])

    def test_a_label_of_anything_but_a_name_is_not_a_header(self) -> None:
        for label in ('" + x + "', " rsa ", " RSA-1 ", "\n"):
            with self.subTest(label=label):
                self.assertEqual(findings(f"{DASHES}BEGIN{label}PRIVATE KEY{DASHES}"), [])


class UrlCredentials(unittest.TestCase):
    def test_a_token_inside_a_remote_url_is_found(self) -> None:
        url = "https:" + "//" + "x-access-token:" + BODY + "@github.com/pnpm/pnpm.git"
        self.assertEqual([one.kind for one in findings(url)], ["a credential inside a URL"])

    def test_a_url_with_no_credentials_is_not_a_finding(self) -> None:
        self.assertEqual(findings("https://github.com/pnpm/pnpm.git"), [])

    def test_an_email_address_is_not_a_finding(self) -> None:
        self.assertEqual(findings("reported by someone at example.com, see https://example.com/x"), [])

    def test_a_host_with_a_port_is_not_a_finding(self) -> None:
        self.assertEqual(findings("https://example.com:8080/path"), [])


class Report(unittest.TestCase):
    def test_nothing_found_is_nothing_printed(self) -> None:
        self.assertIsNone(report([]))

    def test_the_secret_itself_is_never_printed(self) -> None:
        token = credential("ghp_")
        printed = report(findings(token))
        assert printed is not None
        self.assertNotIn(token, printed)
        self.assertNotIn(BODY, printed)

    def test_the_kind_and_the_opening_are_printed(self) -> None:
        printed = report(findings(credential("github_pat_")))
        assert printed is not None
        self.assertIn("fine-grained personal access token", printed)
        self.assertIn("github_pat_", printed)

    def test_it_says_to_revoke_before_rewriting(self) -> None:
        printed = report(findings(credential("ghp_")))
        assert printed is not None
        self.assertLess(printed.index("Revoke"), printed.index("Amend"))

    def test_one_credential_written_twice_is_named_once(self) -> None:
        token = credential("ghp_")
        printed = report(findings(f"{token} and again {token}"))
        assert printed is not None
        self.assertEqual(printed.count("a GitHub personal access token"), 1)


class ARecipientKey(unittest.TestCase):
    """The key `tools/keygen.py` writes, which a commit must never carry.

    `tools/keygen.py` refuses a destination inside this repository and
    `.gitignore` names the default file, so this is the third of three guards.
    """

    def test_the_private_key_is_found(self) -> None:
        found = findings(keypair.generate().private_key)
        self.assertEqual([finding.kind for finding in found], ["a remote control private key"])

    def test_the_finding_shows_the_prefix_and_not_the_key(self) -> None:
        private_key = keypair.generate().private_key
        shown = findings(private_key)[0].shown
        self.assertTrue(shown.startswith(keyprefix.PRIVATE))
        self.assertNotIn(shown.rstrip("…"), private_key[len(shown) :])

    def test_it_is_found_inside_a_line_of_prose(self) -> None:
        """A key pasted into a message sits among other words."""
        private_key = keypair.generate().private_key
        found = findings(f"the key I generated was {private_key} and it works")
        self.assertEqual(len(found), 1)

    def test_a_base64url_key_whose_body_holds_a_hyphen_is_still_found(self) -> None:
        """The body is base64url, which `SECRET_CHARACTERS` leaves `-` out of.

        A key whose first hyphen falls early would otherwise be missed, and the
        first one falls within 64 characters more often than not.
        """
        for _ in range(32):
            private_key = keypair.generate().private_key
            body = private_key[len(keyprefix.PRIVATE) :]
            if "-" not in body[:64]:
                continue
            with self.subTest(hyphen=body.index("-")):
                self.assertEqual(len(findings(private_key)), 1)

    def test_the_public_key_is_not_a_finding_because_it_is_meant_to_be_published(self) -> None:
        self.assertEqual(findings(keypair.generate().public_key), [])

    def test_the_prefix_alone_is_not_a_finding(self) -> None:
        """So this repository's own prose about the prefix passes the hooks."""
        self.assertEqual(findings(f"a key starts {keyprefix.PRIVATE}"), [])
