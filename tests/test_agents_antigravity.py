"""Tests for the Antigravity (Google) agent permission sources."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, antigravity  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RuleReadStatus,
)

MCP_SECRET = "ghp_FAKEtoken1234567890abcd"


def _config_fixture():
    """A realistic ~/.gemini/config/config.json userSettings payload."""
    return {
        "userSettings": {
            "allowedCommands": ["git status", "npm run build", 42],
            "deniedCommands": ["rm -rf ~"],
            "globalPermissionGrants": {
                "allow": ["mcp_tool:linear:create_issue", "browser_navigation"],
                "ask": ["terminal_command"],
                "deny": ["delete_file"],
            },
            "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_AUTO",
            "artifactReviewMode": "ARTIFACT_REVIEW_MODE_TURBO",
            "internetAccessPolicy": "AGENT_SETTING_POLICY_ALLOW",
            "sandboxAllowNetwork": True,
            "allowAgentAccessGitignoreFiles": False,
            "theme": "dark",
        },
        "onboardingComplete": True,
    }


class _AntigravityCase(unittest.TestCase):
    """Shared fixture: a fake HOME with ~/.gemini/config/ underneath."""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.config_dir = os.path.join(self.home, ".gemini", "config")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.home, ignore_errors=True)

    def _write_json(self, relpath, data):
        path = os.path.join(self.config_dir, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f)
        return path

    def _discover(self):
        with mock.patch.dict(os.environ, {"HOME": self.home,
                                          "USERPROFILE": self.home}):
            return antigravity.discover_user_sources()

    def _doc(self, label_part):
        matches = [d for d in self._discover() if label_part in d.info.label]
        self.assertEqual(len(matches), 1,
                         f"expected one doc labeled *{label_part}*")
        return matches[0]


class TestDiscovery(_AntigravityCase):
    def test_discover_absent_and_empty_config_dir(self):
        self.assertEqual(self._discover(), ())          # no ~/.gemini at all
        os.makedirs(self.config_dir)
        self.assertEqual(self._discover(), ())          # dir with no files

    def test_discover_full_set_types_labels_and_order(self):
        self._write_json("config.json", _config_fixture())
        proj = self._write_json(os.path.join("projects", "a1b2c3.json"),
                                {"permissionGrants": {"allow": ["read_file"]}})
        self._write_json("mcp_config.json", {"mcpServers": {}})

        docs = self._discover()

        self.assertEqual(len(docs), 4)
        grants, policy, project, mcp = docs
        self.assertIsInstance(grants, _base.MappedJsonGrantDocument)
        self.assertTrue(grants.info.editable)
        self.assertEqual(grants.info.label,
                         "Antigravity · command/permission grants")
        self.assertIsInstance(policy, _base.ReadOnlyRulesDocument)
        self.assertFalse(policy.info.editable)
        self.assertEqual(policy.info.label, "Antigravity · policy (read-only)")
        self.assertIsInstance(project, _base.ReadOnlyRulesDocument)
        self.assertFalse(project.info.editable)
        self.assertEqual(project.info.label,
                         "Antigravity · project a1b2c3.json (read-only)")
        self.assertEqual(os.path.realpath(project.info.path),
                         os.path.realpath(proj))
        self.assertIsInstance(mcp, _base.ReadOnlyRulesDocument)
        self.assertFalse(mcp.info.editable)
        self.assertEqual(mcp.info.label, "Antigravity · MCP servers (read-only)")
        for doc in docs:
            self.assertIs(doc.info.scope, PermissionScope.USER)
            self.assertIs(doc.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)

    def test_discover_config_only_yields_grants_and_policy_docs(self):
        target = self._write_json("config.json", _config_fixture())
        docs = self._discover()
        self.assertEqual(len(docs), 2)
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(target)] * 2)

    def test_discover_project_files_are_sorted(self):
        self._write_json(os.path.join("projects", "beta.json"), {})
        self._write_json(os.path.join("projects", "alpha.json"), {})
        docs = self._discover()
        self.assertEqual([d.info.label for d in docs],
                         ["Antigravity · project alpha.json (read-only)",
                          "Antigravity · project beta.json (read-only)"])


class TestGrantsDocument(_AntigravityCase):
    def setUp(self):
        super().setUp()
        self.path = self._write_json("config.json", _config_fixture())

    def test_read_rules_commands_then_grants_skipping_non_strings(self):
        res = self._doc("command/permission grants").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["command: git status", "command: npm run build",
                          "grant: mcp_tool:linear:create_issue",
                          "grant: browser_navigation"])

    def test_remove_is_surgical_and_preserves_unrelated_keys(self):
        res = self._doc("command/permission grants").remove_rules([
            PermissionRule("command: git status"),
            PermissionRule("grant: browser_navigation"),
        ])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 2)
        self.assertEqual(res.remaining, 2)
        with open(self.path) as f:
            data = json.load(f)
        settings = data["userSettings"]
        self.assertEqual(settings["allowedCommands"], ["npm run build", 42])
        self.assertEqual(settings["globalPermissionGrants"]["allow"],
                         ["mcp_tool:linear:create_issue"])
        # Protective lists and unrelated settings survive the rewrite intact.
        self.assertEqual(settings["deniedCommands"], ["rm -rf ~"])
        self.assertEqual(settings["globalPermissionGrants"]["ask"],
                         ["terminal_command"])
        self.assertEqual(settings["globalPermissionGrants"]["deny"],
                         ["delete_file"])
        self.assertEqual(settings["autoExecutionPolicy"],
                         "CASCADE_COMMANDS_AUTO_EXECUTION_AUTO")
        self.assertEqual(settings["theme"], "dark")
        self.assertIs(data["onboardingComplete"], True)

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc("command/permission grants").remove_rules(
            [PermissionRule("command: nope")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 4)
        with open(self.path) as f:
            self.assertEqual(json.load(f), _config_fixture())  # untouched

    def test_remove_refuses_symlink(self):
        real = os.path.join(self.home, "real-config.json")
        os.replace(self.path, real)
        try:
            os.symlink(real, self.path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        res = self._doc("command/permission grants").remove_rules(
            [PermissionRule("command: git status")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        self.assertIs(res.status, RemovalStatus.ERROR_FILE_IO)
        with open(real) as f:
            self.assertEqual(json.load(f), _config_fixture())  # untouched

    def test_read_rules_corrupt_config_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = self._doc("command/permission grants").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_read_rules_empty_config_is_zero_rules_ok(self):
        with open(self.path, "w") as f:
            f.write("")
        res = self._doc("command/permission grants").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())


class TestPolicyDocument(_AntigravityCase):
    def setUp(self):
        super().setUp()
        self.path = self._write_json("config.json", _config_fixture())

    def test_read_rules_surfaces_granting_policies_only(self):
        res = self._doc("policy").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(
            [r.text for r in res.rules],
            ["autoExecutionPolicy = CASCADE_COMMANDS_AUTO_EXECUTION_AUTO",
             "artifactReviewMode = TURBO",
             "internetAccessPolicy = ALLOW",
             "sandboxAllowNetwork = true"])
        # allowAgentAccessGitignoreFiles is False in the fixture — not listed.

    def test_read_rules_benign_settings_yield_no_rules(self):
        self._write_json("config.json", {"userSettings": {
            "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_OFF",
            "artifactReviewMode": "ARTIFACT_REVIEW_MODE_MANUAL",
            "internetAccessPolicy": "AGENT_SETTING_POLICY_ASK",
            "sandboxAllowNetwork": False,
            "remoteControlEnabled": False,
        }})
        res = self._doc("policy").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_corrupt_config_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = self._doc("policy").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only_and_writes_nothing(self):
        res = self._doc("policy").remove_rules(
            [PermissionRule("internetAccessPolicy = ALLOW")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path) as f:
            self.assertEqual(json.load(f), _config_fixture())  # untouched


class TestProjectDocument(_AntigravityCase):
    def setUp(self):
        super().setUp()
        self.path = self._write_json(
            os.path.join("projects", "a1b2c3.json"),
            {"permissionGrants": {"allow": ["run_command:git", "read_file"],
                                  "deny": ["delete_file"]},
             "settings": {
                 "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
                 "fileAccessPolicy": "ALLOW",
                 "internetPolicy": "DENY"}})

    def test_read_rules_grants_and_granting_settings(self):
        res = self._doc("project a1b2c3.json").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(
            [r.text for r in res.rules],
            ["grant: run_command:git", "grant: read_file",
             "autoExecutionPolicy = CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
             "fileAccessPolicy = ALLOW"])
        # deny grants and internetPolicy = DENY are protective — not surfaced.

    def test_remove_is_read_only(self):
        res = self._doc("project a1b2c3.json").remove_rules(
            [PermissionRule("grant: read_file")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path) as f:
            self.assertIn("read_file",
                          json.load(f)["permissionGrants"]["allow"])


class TestMcpDocument(_AntigravityCase):
    def setUp(self):
        super().setUp()
        self.path = self._write_json("mcp_config.json", {"mcpServers": {
            "github": {"command": "npx",
                       "args": ["-y", "@modelcontextprotocol/server-github"],
                       "env": {"GITHUB_TOKEN": MCP_SECRET}},
            "linear": {"serverUrl": "https://mcp.linear.app/sse"},
            "mystery": {},
        }})

    def test_read_rules_lists_servers_without_env_values(self):
        res = self._doc("MCP servers").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["mcp server: github (npx)",
                          "mcp server: linear (https://mcp.linear.app/sse)",
                          "mcp server: mystery (?)"])
        for rule in res.rules:
            self.assertNotIn(MCP_SECRET, rule.text)
            self.assertNotIn("GITHUB_TOKEN", rule.text)

    def test_empty_mcp_config_reads_as_zero_rules_ok(self):
        # Regression: an empty file means "no grants", never an audit error.
        with open(self.path, "w") as f:
            f.write("")
        res = self._doc("MCP servers").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only(self):
        res = self._doc("MCP servers").remove_rules(
            [PermissionRule("mcp server: github (npx)")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path) as f:
            self.assertIn("github", json.load(f)["mcpServers"])


if __name__ == "__main__":
    unittest.main()
