"""Tests for the minimal TOML reader (both tomllib and fallback paths)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core import tomlread  # noqa: E402

SAMPLE = '''
# Codex-style config
approval_policy = "never"   # trailing comment
sandbox_mode = "danger-full-access"
count = 3
flag = true
allowed = ["git status", "ls -la"]

[projects."/Users/alice/repo"]
trust_level = "trusted"

[tools]
web_search = true
'''


class ParseCases(unittest.TestCase):
    def parse(self, text):
        return tomlread.load_toml(text)

    def test_sample_top_level(self):
        data = self.parse(SAMPLE)
        self.assertEqual(data["approval_policy"], "never")
        self.assertEqual(data["sandbox_mode"], "danger-full-access")
        self.assertEqual(data["count"], 3)
        self.assertIs(data["flag"], True)
        self.assertEqual(data["allowed"], ["git status", "ls -la"])

    def test_quoted_dotted_table(self):
        data = self.parse(SAMPLE)
        self.assertEqual(
            data["projects"]["/Users/alice/repo"]["trust_level"], "trusted")

    def test_plain_table(self):
        self.assertIs(self.parse(SAMPLE)["tools"]["web_search"], True)

    def test_hash_inside_string_kept(self):
        data = self.parse('name = "a#b"\n')
        self.assertEqual(data["name"], "a#b")

    def test_empty_and_garbage_degrade_to_empty(self):
        self.assertEqual(self.parse(""), {})
        self.assertEqual(self.parse("not toml at all ][")
                         .get("nonexistent"), None)


class FallbackCases(unittest.TestCase):
    """Pin the 3.10 fallback behavior regardless of the running interpreter."""

    def parse(self, text):
        return tomlread._fallback_loads(text)

    def test_matches_sample(self):
        data = self.parse(SAMPLE)
        self.assertEqual(data["approval_policy"], "never")
        self.assertEqual(
            data["projects"]["/Users/alice/repo"]["trust_level"], "trusted")
        self.assertEqual(data["allowed"], ["git status", "ls -la"])

    def test_out_of_subset_is_skipped_not_guessed(self):
        # escapes, multiline arrays, arrays-of-tables: skipped silently
        data = self.parse('a = "with \\" escape"\nb = 1\n[[items]]\nc = 2\n')
        self.assertNotIn("a", data)
        self.assertEqual(data["b"], 1)
        self.assertNotIn("c", data)      # [[items]] disables until next header

    def test_keys_after_bad_table_not_misattributed(self):
        data = self.parse("[ok]\nx = 1\n[bad ] name]\ny = 2\n[ok2]\nz = 3\n")
        self.assertEqual(data["ok"], {"x": 1})
        self.assertEqual(data["ok2"], {"z": 3})
        self.assertNotIn("y", data.get("ok", {}))


if __name__ == "__main__":
    unittest.main()
