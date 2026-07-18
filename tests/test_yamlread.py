"""Tests for the minimal YAML reader used for agent configs."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core import yamlread  # noqa: E402

SAMPLE = """
# Hermes-style config
command_allowlist:
  - recursive delete
  - "podman *"

approvals:
  mode: "off"
  cron_mode: approve
  deny:
    - "git push --force*"

delegation:
  subagent_auto_approve: true

count: 3
name: hermes
"""


class ParseCases(unittest.TestCase):
    def setUp(self):
        self.data = yamlread.load_yaml(SAMPLE)

    def test_top_level_list(self):
        self.assertEqual(self.data["command_allowlist"],
                         ["recursive delete", "podman *"])

    def test_nested_mapping(self):
        self.assertEqual(self.data["approvals"]["mode"], "off")
        self.assertEqual(self.data["approvals"]["cron_mode"], "approve")

    def test_nested_list(self):
        self.assertEqual(self.data["approvals"]["deny"], ["git push --force*"])

    def test_bool_and_int(self):
        self.assertIs(self.data["delegation"]["subagent_auto_approve"], True)
        self.assertEqual(self.data["count"], 3)

    def test_plain_scalar(self):
        self.assertEqual(self.data["name"], "hermes")

    def test_comments_and_quotes(self):
        data = yamlread.load_yaml('key: "a # not comment"  # real comment\n')
        self.assertEqual(data["key"], "a # not comment")

    def test_out_of_subset_skipped(self):
        data = yamlread.load_yaml(
            "a: &anchor 1\nb: *anchor\nc: |\n  block\nd: 2\n")
        self.assertNotIn("a", data)      # anchors: skipped, not guessed
        self.assertNotIn("b", data)
        self.assertEqual(data["d"], 2)

    def test_empty(self):
        self.assertEqual(yamlread.load_yaml(""), {})
        self.assertEqual(yamlread.load_yaml("---\n"), {})

    def test_deeper_nesting(self):
        data = yamlread.load_yaml(
            "a:\n  b:\n    c: 1\n  d: 2\ne: 3\n")
        self.assertEqual(data["a"]["b"]["c"], 1)
        self.assertEqual(data["a"]["d"], 2)
        self.assertEqual(data["e"], 3)


if __name__ == "__main__":
    unittest.main()
