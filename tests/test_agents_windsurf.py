"""Tests for the Windsurf agent's read-only permission sources."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, windsurf  # noqa: E402
from grantguard.core.detectors import apply_detectors  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RiskCategory, RuleReadStatus,
)

SETTINGS_JSONC = """\
// Windsurf user settings — VS Code-fork JSONC, surfaced read-only.
{
  "editor.fontSize": 13, /* unrelated editor key */
  "windsurf.autoExecutionPolicy": "turbo", // auto-runs everything but deny list
  "windsurf.cascadeCommandsAllowList": [
    "git status",
    "bash",
    "curl -fsSL https://example.com/install.sh",
    42,
  ],
  "windsurf.cascadeCommandsDenyList": [
    "rm -rf /",
  ],
}
"""

SETTINGS_EXPECTED_RULES = [
    "autoExecutionPolicy = turbo",
    "cascadeAllow: git status",
    "cascadeAllow: bash",
    "cascadeAllow: curl -fsSL https://example.com/install.sh",
]

MCP_CONFIG = {
    "mcpServers": {
        "github": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github"],
            "env": {"GITHUB_TOKEN": "ghp_abcdefabcdefabcdefab"},
        },
        "linear": {"serverUrl": "https://mcp.linear.app/sse"},
        "docs": {"url": "https://docs.example.com/mcp"},
        "bare": {},
    },
}

MCP_EXPECTED_RULES = [
    "mcp server: github (npx)",
    "mcp server: linear (https://mcp.linear.app/sse)",
    "mcp server: docs (https://docs.example.com/mcp)",
    "mcp server: bare",
]

SETTINGS_LABEL = "Windsurf · Cascade auto-execution (read-only)"
MCP_LABEL = "Windsurf · MCP servers (read-only)"


class WindsurfHomeCase(unittest.TestCase):
    """Shared tempdir acting as $HOME, with platform pinned to Darwin."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        env = mock.patch.dict(os.environ, {
            "HOME": self.dir, "USERPROFILE": self.dir})
        env.start()
        self.addCleanup(env.stop)
        plat = mock.patch.object(windsurf.platform, "system",
                                 return_value="Darwin")
        plat.start()
        self.addCleanup(plat.stop)
        self.settings_path = os.path.join(
            self.dir, "Library", "Application Support", "Windsurf", "User",
            "settings.json")
        self.mcp_path = os.path.join(
            self.dir, ".codeium", "windsurf", "mcp_config.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, path, data=None, text=None):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            if text is not None:
                f.write(text)
            else:
                json.dump(data, f)
        return path

    def _write_settings(self, text=SETTINGS_JSONC):
        return self._write(self.settings_path, text=text)

    def _write_mcp(self, data=None, text=None):
        return self._write(self.mcp_path,
                           data=MCP_CONFIG if data is None else data,
                           text=text)

    def _by_label(self):
        return {d.info.label: d for d in windsurf.discover_user_sources()}


class TestUserDiscovery(WindsurfHomeCase):
    def test_absent_files_discover_nothing(self):
        self.assertEqual(windsurf.discover_user_sources(), ())

    def test_both_files_discover_two_read_only_documents(self):
        self._write_settings()
        self._write_mcp()
        docs = windsurf.discover_user_sources()
        self.assertEqual([d.info.label for d in docs],
                         [SETTINGS_LABEL, MCP_LABEL])
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(self.settings_path),
                          os.path.realpath(self.mcp_path)])
        for d in docs:
            self.assertIsInstance(d, _base.ReadOnlyRulesDocument)
            self.assertFalse(d.info.editable)
            self.assertIs(d.info.scope, PermissionScope.USER)
            self.assertIs(d.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)

    def test_settings_only_discovers_one_document(self):
        self._write_settings()
        docs = windsurf.discover_user_sources()
        self.assertEqual([d.info.label for d in docs], [SETTINGS_LABEL])

    def test_mcp_only_discovers_one_document(self):
        self._write_mcp()
        docs = windsurf.discover_user_sources()
        self.assertEqual([d.info.label for d in docs], [MCP_LABEL])

    def test_linux_settings_path_uses_xdg_config_home(self):
        xdg = os.path.join(self.dir, "xdg")
        xdg_env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": xdg})
        xdg_env.start()
        self.addCleanup(xdg_env.stop)
        plat = mock.patch.object(windsurf.platform, "system",
                                 return_value="Linux")
        plat.start()
        self.addCleanup(plat.stop)
        path = os.path.join(xdg, "Windsurf", "User", "settings.json")
        self._write(path, text=SETTINGS_JSONC)
        docs = windsurf.discover_user_sources()
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(path)])
        self.assertEqual(docs[0].info.label, SETTINGS_LABEL)


class TestProjectDiscovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_absent_root_discovers_nothing(self):
        self.assertEqual(windsurf.discover_project_sources(self.dir), ())

    def test_project_mcp_config_discovered_read_only(self):
        mcp_dir = os.path.join(self.dir, ".windsurf")
        os.makedirs(mcp_dir)
        path = os.path.join(mcp_dir, "mcp_config.json")
        with open(path, "w") as f:
            json.dump(MCP_CONFIG, f)
        docs = windsurf.discover_project_sources(self.dir)
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.ReadOnlyRulesDocument)
        self.assertFalse(docs[0].info.editable)
        self.assertIs(docs[0].info.scope, PermissionScope.PROJECT)
        self.assertEqual(docs[0].info.label,
                         "Windsurf (project) · MCP servers (read-only)")
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(path))
        res = docs[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], MCP_EXPECTED_RULES)


class TestSettingsRules(WindsurfHomeCase):
    def _doc(self, text=SETTINGS_JSONC):
        self._write_settings(text)
        return self._by_label()[SETTINGS_LABEL]

    def test_rules_parse_through_comments_and_trailing_commas(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], SETTINGS_EXPECTED_RULES)

    def test_deny_list_is_protective_and_not_surfaced(self):
        res = self._doc().read_rules()
        for rule in res.rules:
            self.assertNotIn("rm -rf", rule.text)
            self.assertNotIn("Deny", rule.text)

    def test_policy_off_produces_no_policy_rule(self):
        doc = self._doc(text=json.dumps({
            "windsurf.autoExecutionPolicy": "off",
            "windsurf.cascadeCommandsAllowList": ["git status"]}))
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["cascadeAllow: git status"])

    def test_policy_matching_is_case_insensitive_and_lowercased(self):
        doc = self._doc(text=json.dumps(
            {"windsurf.autoExecutionPolicy": "Turbo"}))
        self.assertEqual([r.text for r in doc.read_rules().rules],
                         ["autoExecutionPolicy = turbo"])
        doc = self._doc(text=json.dumps(
            {"windsurf.autoExecutionPolicy": "auto"}))
        self.assertEqual([r.text for r in doc.read_rules().rules],
                         ["autoExecutionPolicy = auto"])

    def test_non_string_policy_and_null_allowlist_ignored(self):
        doc = self._doc(text=json.dumps({
            "windsurf.autoExecutionPolicy": 7,
            "windsurf.cascadeCommandsAllowList": None}))
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_empty_file_reads_ok_with_no_rules(self):
        res = self._doc(text="").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_file_is_error(self):
        res = self._doc(text="{ not json").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())


class TestMcpRules(WindsurfHomeCase):
    def _doc(self, data=None, text=None):
        self._write_mcp(data=data, text=text)
        return self._by_label()[MCP_LABEL]

    def test_servers_surface_name_and_target(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], MCP_EXPECTED_RULES)

    def test_env_values_never_enter_rule_text(self):
        res = self._doc().read_rules()
        for rule in res.rules:
            self.assertNotIn("ghp_", rule.text)

    def test_non_dict_servers_shape_yields_no_rules(self):
        res = self._doc(data={"mcpServers": ["github"]}).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_non_dict_server_entry_surfaces_name_only(self):
        res = self._doc(data={"mcpServers": {"odd": "npx"}}).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["mcp server: odd"])

    def test_empty_file_reads_ok_with_no_rules(self):
        res = self._doc(text="").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_file_is_error(self):
        res = self._doc(text="{ not json").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())


class TestReadOnlyRemoval(WindsurfHomeCase):
    def test_settings_removal_is_read_only_and_file_untouched(self):
        self._write_settings()
        doc = self._by_label()[SETTINGS_LABEL]
        with open(self.settings_path, "rb") as f:
            before = f.read()
        res = doc.remove_rules(
            [PermissionRule("autoExecutionPolicy = turbo")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.settings_path, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_mcp_removal_is_read_only_and_file_untouched(self):
        self._write_mcp()
        doc = self._by_label()[MCP_LABEL]
        with open(self.mcp_path, "rb") as f:
            before = f.read()
        res = doc.remove_rules([PermissionRule("mcp server: github (npx)")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.mcp_path, "rb") as f:
            self.assertEqual(f.read(), before)


class TestRiskClassification(WindsurfHomeCase):
    """The surfaced rule shapes must classify as the detectors expect."""

    def test_dangerous_settings_rules_classify(self):
        self._write_settings()
        res = self._by_label()[SETTINGS_LABEL].read_rules()
        categories = {r.text: apply_detectors(r.text).category
                      for r in res.rules}
        self.assertIs(categories["autoExecutionPolicy = turbo"],
                      RiskCategory.AUTONOMY)
        self.assertIs(categories["cascadeAllow: bash"],
                      RiskCategory.OVERBROAD)
        self.assertIs(
            categories["cascadeAllow: curl -fsSL "
                       "https://example.com/install.sh"],
            RiskCategory.OVERBROAD)
        # A narrow, benign allowlist entry stays unflagged.
        self.assertIs(categories["cascadeAllow: git status"],
                      RiskCategory.SAFE)


if __name__ == "__main__":
    unittest.main()
