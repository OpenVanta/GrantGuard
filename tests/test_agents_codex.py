"""Tests for the Codex agent permission sources (read-only TOML/execpolicy)."""
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, codex  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RuleReadStatus,
)

CONFIG_TOML = '''# Codex CLI configuration
model = "gpt-5-codex"
approval_policy = "never"
sandbox_mode = "workspace-write"

[sandbox_workspace_write]
network_access = true
writable_roots = ["/tmp/scratch", "/Users/alice/data"]

[projects."/x"]
trust_level = "trusted"

[profiles.full_auto]
approval_policy = "never"
sandbox_mode = "danger-full-access"
'''

CONFIG_RULES = [
    "approval_policy = never",
    "sandbox_mode = workspace-write",
    "sandbox_workspace_write.network_access = true",
    "writable_root: /tmp/scratch",
    "writable_root: /Users/alice/data",
    "trust: /x = trusted",
    "profile.full_auto: approval_policy = never",
    "profile.full_auto: sandbox_mode = danger-full-access",
]

RULES_STARLARK = '''# Codex execpolicy rules
prefix_rule(
    pattern = ["git", "status"],
    decision = "allow",
)

prefix_rule(
    pattern = ["npm", "install"],
    decision = "prompt",
)

prefix_rule(
    pattern = ["rm", "-rf"],
    decision = "forbidden",
)
'''


class CodexHomeCase(unittest.TestCase):
    """Shared temp-home scaffolding; discovery runs against a fake $HOME."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, relpath, text):
        path = os.path.join(self.dir, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def _discover(self):
        with mock.patch.dict(os.environ,
                             {"HOME": self.dir, "USERPROFILE": self.dir}):
            return codex.discover_user_sources()


class TestCodexDiscovery(CodexHomeCase):
    def test_discover_absent_returns_empty(self):
        self.assertEqual(self._discover(), ())

    def test_discover_config_is_read_only_user_doc(self):
        config = self._write(os.path.join(".codex", "config.toml"), CONFIG_TOML)
        docs = self._discover()
        self.assertEqual(len(docs), 1)
        doc = docs[0]
        self.assertIsInstance(doc, _base.ReadOnlyRulesDocument)
        self.assertEqual(doc.info.path, config)
        self.assertIs(doc.info.scope, PermissionScope.USER)
        self.assertIs(doc.info.discovered_by, DiscoveryMethod.PRECEDENCE_CHAIN)
        self.assertFalse(doc.info.editable)
        self.assertEqual(doc.info.label,
                         "Codex (~/.codex/config.toml · read-only)")

    def test_discover_rules_files_sorted_after_config(self):
        self._write(os.path.join(".codex", "config.toml"), CONFIG_TOML)
        self._write(os.path.join(".codex", "rules", "b.rules"), RULES_STARLARK)
        self._write(os.path.join(".codex", "rules", "a.rules"), RULES_STARLARK)
        self._write(os.path.join(".codex", "rules", "notes.txt"), "not rules")
        docs = self._discover()
        self.assertEqual([os.path.basename(d.info.path) for d in docs],
                         ["config.toml", "a.rules", "b.rules"])
        self.assertEqual(docs[1].info.label,
                         "Codex execpolicy (a.rules · read-only)")
        self.assertTrue(all(not d.info.editable for d in docs))

    def test_discover_rules_without_config(self):
        self._write(os.path.join(".codex", "rules", "default.rules"),
                    RULES_STARLARK)
        docs = self._discover()
        self.assertEqual([os.path.basename(d.info.path) for d in docs],
                         ["default.rules"])


class TestCodexConfigDocument(CodexHomeCase):
    def _config_doc(self, text=CONFIG_TOML):
        self.path = self._write(os.path.join(".codex", "config.toml"), text)
        return self._discover()[0]

    def test_read_rules_surfaces_policy_projects_and_profiles(self):
        res = self._config_doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], CONFIG_RULES)

    def test_read_rules_skips_non_permission_shapes(self):
        res = self._config_doc('''model = "gpt-5-codex"

[sandbox_workspace_write]
network_access = false
writable_roots = ["/ok", 3]

[projects."/y"]
name = "no trust level here"

[profiles.quiet]
model = "mini"
''').read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["writable_root: /ok"])

    def test_read_rules_empty_file_is_ok_with_no_rules(self):
        res = self._config_doc("").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_garbage_toml_degrades_to_no_rules(self):
        # load_toml deliberately degrades unparseable TOML to "no grants
        # surfaced" rather than failing the audit mid-run.
        res = self._config_doc("not toml at all ][").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_missing_file_is_error(self):
        doc = self._config_doc()
        os.remove(self.path)
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only_and_writes_nothing(self):
        doc = self._config_doc()
        res = doc.remove_rules([PermissionRule("approval_policy = never")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path) as f:
            self.assertEqual(f.read(), CONFIG_TOML)  # untouched


class TestCodexRulesDocument(CodexHomeCase):
    def _rules_doc(self, text=RULES_STARLARK):
        self.path = self._write(
            os.path.join(".codex", "rules", "default.rules"), text)
        return self._discover()[0]

    def test_only_allow_prefix_rules_surface(self):
        res = self._rules_doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ['execpolicy allow: ["git", "status"]'])

    def test_multiline_pattern_is_whitespace_normalized(self):
        res = self._rules_doc('''prefix_rule(
    pattern = [
        "cargo",
        "build",
    ],
    decision = "allow",
)
''').read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ['execpolicy allow: [ "cargo", "build", ]'])

    def test_allow_without_pattern_is_flagged_unparsed(self):
        res = self._rules_doc('prefix_rule(decision = "allow")\n').read_rules()
        self.assertEqual([r.text for r in res.rules],
                         ["execpolicy allow: <unparsed pattern>"])

    def test_empty_rules_file_is_ok_with_no_rules(self):
        res = self._rules_doc("").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_missing_file_is_error(self):
        doc = self._rules_doc()
        os.remove(self.path)
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)

    def test_remove_is_read_only_and_writes_nothing(self):
        doc = self._rules_doc()
        res = doc.remove_rules(
            [PermissionRule('execpolicy allow: ["git", "status"]')])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path) as f:
            self.assertEqual(f.read(), RULES_STARLARK)  # untouched


if __name__ == "__main__":
    unittest.main()
