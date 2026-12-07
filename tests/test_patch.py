"""Only a patch's added lines publish anything.

The case that matters is the second one: scanning a whole patch would reject the
commit that takes a leaked credential out of a file, and the only way past that
rejection is the flag that turns every check off.
"""

from __future__ import annotations

import unittest

from lib.patch import added

PATCH = """diff --git a/config.py b/config.py
index 1111111..2222222 100644
--- a/config.py
+++ b/config.py
@@ -1,3 +1,3 @@
 unchanged = "context"
-removed = "the old value"
+added = "the new value"
"""


class Added(unittest.TestCase):
    def test_an_added_line_is_handed_back_without_its_marker(self) -> None:
        self.assertEqual(added(PATCH), 'added = "the new value"')

    def test_a_removed_line_is_left_out_so_deleting_a_leak_is_not_rejected(self) -> None:
        self.assertNotIn("the old value", added(PATCH))

    def test_a_context_line_is_left_out_because_it_is_already_published(self) -> None:
        self.assertNotIn("context", added(PATCH))

    def test_the_file_header_is_not_mistaken_for_content(self) -> None:
        self.assertNotIn("b/config.py", added(PATCH))

    def test_an_added_line_that_begins_with_a_plus_keeps_it(self) -> None:
        self.assertEqual(added("@@\n++added\n"), "+added")

    def test_an_empty_patch_adds_nothing(self) -> None:
        self.assertEqual(added(""), "")
