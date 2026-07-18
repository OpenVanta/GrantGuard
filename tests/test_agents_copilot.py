"""Tests for the GitHub Copilot agent permission sources (CLI + VS Code)."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, copilot  # noqa: E402
from grantguard.core.detectors import apply_detectors  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RiskCategory, RuleReadStatus,
)

LABEL_APPROVALS = "Copilot CLI · tool approvals"
LABEL_URLS = "Copilot CLI · allowed URLs (read-only)"
LABEL_TRUST = "Copilot CLI · trusted folders (read-only)"
LABEL_MCP = "Copilot CLI · MCP servers (read-only)"
LABEL_VSCODE = "Copilot (VS Code) · agent auto-approve (read-only)"

PERMISSIONS_CONFIG = {
    "locations": {
        "/Users/dev/myrepo": {
            "tool_approvals": [
                {"kind": "commands",
                 "commandIdentifiers": ["git:*", "npm test"]},
                {"kind": "write"},
                {"kind": "mcp", "serverName": "github",
                 "toolName": "create_issue"},
            ],
            "allowed_directories": ["/Users/dev/myrepo/scripts"],
        },
        "/Users/dev/other": {
            "tool_approvals": [{"kind": "read"}],
            "trust_level": "session",
        },
    },
    "version": 1,
}

EXPECTED_APPROVAL_RULES = [
    "tool-approval [myrepo]: command git:*",
    "tool-approval [myrepo]: command npm test",
    "tool-approval [myrepo]: write",
    "tool-approval [myrepo]: mcp github:create_issue",
    "allowed-directory [myrepo]: /Users/dev/myrepo/scripts",
    "tool-approval [other]: read",
]

SETTINGS_JSONC = """\
// Copilot CLI settings — JSONC, must stay read-only.
{
  "allowedUrls": [
    "https://docs.github.com",
    "*", // blanket URL grant
  ],
  "deniedUrls": ["https://blocked.example"], /* protective, not surfaced */
  "permissions": { "disableBypassPermissionsMode": true },
  "theme": "dark",
}
"""

EXPECTED_URL_RULES = ["allowedUrl: https://docs.github.com", "allowedUrl: *"]

CONFIG_STATE = {
    "trustedFolders": ["/", "/Users/dev/proj", 42],
    "lastBannerVersion": "1.0",
}

MCP_CONFIG = {
    "mcpServers": {
        "github": {"command": "gh-mcp-server"},
        "remote": {"url": "https://mcp.example.com/sse"},
        "alt": {"serverUrl": "https://alt.example.com"},
        "bare": {},
    },
}

EXPECTED_MCP_RULES = [
    "mcp server: github (gh-mcp-server)",
    "mcp server: remote (https://mcp.example.com/sse)",
    "mcp server: alt (https://alt.example.com)",
    "mcp server: bare",
]

VSCODE_SETTINGS = """\
// VS Code user settings — Copilot agent mode, JSONC.
{
  "editor.fontSize": 14, // unrelated editor pref
  "chat.tools.global.autoApprove": true,
  "chat.tools.terminal.autoApprove": {
    "git status": true,
    "npm": { "approve": true, "matchCommandLine": true },
    "rm -rf": false, /* protective deny stays hidden */
    "curl": { "approve": false },
  },
  "github.copilot.chat.agent.terminal.allowList": {
    "bash": true,
    "del": false,
  },
}
"""

EXPECTED_VSCODE_RULES = [
    "chat.tools.global.autoApprove = true",
    "terminal.autoApprove: git status",
    "terminal.autoApprove: npm",
    "terminal.allowList: bash",
]


class CopilotHomeCase(unittest.TestCase):
    """Shared tempdir acting as $HOME with a ~/.copilot directory."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.copilot_dir = os.path.join(self.dir, ".copilot")
        os.makedirs(self.copilot_dir)
        self.xdg = os.path.join(self.dir, "xdg-config")
        env = mock.patch.dict(os.environ, {
            "HOME": self.dir, "USERPROFILE": self.dir,
            "XDG_CONFIG_HOME": self.xdg})
        env.start()
        self.addCleanup(env.stop)
        # Pin the VS Code user-settings branch to the (patched) Linux XDG
        # path so the real ~/Library or %APPDATA% is never consulted.
        plat = mock.patch.object(copilot.platform, "system",
                                 return_value="Linux")
        plat.start()
        self.addCleanup(plat.stop)
        self.perms_path = os.path.join(self.copilot_dir,
                                       "permissions-config.json")
        self.settings_path = os.path.join(self.copilot_dir, "settings.json")
        self.config_path = os.path.join(self.copilot_dir, "config.json")
        self.mcp_path = os.path.join(self.copilot_dir, "mcp-config.json")
        self.vscode_path = os.path.join(self.xdg, "Code", "User",
                                        "settings.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write_json(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f)

    def _write_text(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def _docs(self):
        return {d.info.label: d for d in copilot.discover_user_sources()}


class TestUserDiscovery(CopilotHomeCase):
    def test_absent_copilot_files_discover_nothing(self):
        # A home without ~/.copilot at all yields nothing…
        empty_home = os.path.join(self.dir, "elsewhere")
        os.makedirs(empty_home)
        with mock.patch.dict(os.environ, {"HOME": empty_home,
                                          "USERPROFILE": empty_home}):
            self.assertEqual(copilot.discover_user_sources(), ())
        # …and so does a bare ~/.copilot dir with no config files.
        self.assertEqual(copilot.discover_user_sources(), ())

    def test_full_home_discovers_five_documents(self):
        self._write_json(self.perms_path, PERMISSIONS_CONFIG)
        self._write_text(self.settings_path, SETTINGS_JSONC)
        self._write_json(self.config_path, CONFIG_STATE)
        self._write_json(self.mcp_path, MCP_CONFIG)
        self._write_text(self.vscode_path, VSCODE_SETTINGS)
        docs = copilot.discover_user_sources()
        self.assertEqual([d.info.label for d in docs],
                         [LABEL_APPROVALS, LABEL_URLS, LABEL_TRUST,
                          LABEL_MCP, LABEL_VSCODE])
        self.assertEqual([d.info.editable for d in docs],
                         [True, False, False, False, False])
        self.assertIsInstance(docs[0], _base.MappedJsonGrantDocument)
        for doc in docs[1:]:
            self.assertIsInstance(doc, _base.ReadOnlyRulesDocument)
        for doc in docs:
            self.assertIs(doc.info.scope, PermissionScope.USER)
            self.assertIs(doc.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(p) for p in
                          (self.perms_path, self.settings_path,
                           self.config_path, self.mcp_path,
                           self.vscode_path)])

    def test_settings_only_discovers_allowed_urls(self):
        self._write_text(self.settings_path, SETTINGS_JSONC)
        docs = copilot.discover_user_sources()
        self.assertEqual([d.info.label for d in docs], [LABEL_URLS])


class TestVsCodeUserSettingsPath(CopilotHomeCase):
    def test_darwin_path(self):
        with mock.patch.object(copilot.platform, "system",
                               return_value="Darwin"):
            self.assertEqual(
                copilot._vscode_user_settings_path(),
                os.path.join(self.dir, "Library", "Application Support",
                             "Code", "User", "settings.json"))

    def test_windows_appdata_path(self):
        appdata = os.path.join(self.dir, "AppData", "Roaming")
        with mock.patch.object(copilot.platform, "system",
                               return_value="Windows"), \
                mock.patch.dict(os.environ, {"APPDATA": appdata}):
            self.assertEqual(
                copilot._vscode_user_settings_path(),
                os.path.join(appdata, "Code", "User", "settings.json"))

    def test_linux_xdg_path(self):
        # setUp pins platform to Linux and XDG_CONFIG_HOME to the tempdir.
        self.assertEqual(
            copilot._vscode_user_settings_path(),
            os.path.join(self.xdg, "Code", "User", "settings.json"))

    def test_linux_without_xdg_falls_back_to_dot_config(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": ""}):
            self.assertEqual(
                copilot._vscode_user_settings_path(),
                os.path.join(self.dir, ".config", "Code", "User",
                             "settings.json"))


class TestProjectDiscovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write_text(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def test_absent_root_discovers_nothing(self):
        self.assertEqual(copilot.discover_project_sources(
            os.path.join(self.dir, "no-such-repo")), ())

    def test_full_project_discovers_three_read_only_documents(self):
        repo_settings = os.path.join(self.dir, ".github", "copilot",
                                     "settings.json")
        repo_local = os.path.join(self.dir, ".github", "copilot",
                                  "settings.local.json")
        vscode_ws = os.path.join(self.dir, ".vscode", "settings.json")
        self._write_text(repo_settings, SETTINGS_JSONC)
        self._write_text(repo_local, SETTINGS_JSONC)
        self._write_text(vscode_ws, VSCODE_SETTINGS)
        docs = copilot.discover_project_sources(self.dir)
        self.assertEqual(
            [d.info.label for d in docs],
            ["Copilot CLI (repo) · allowed URLs (read-only)",
             "Copilot CLI (repo-local) · allowed URLs (read-only)",
             "Copilot (VS Code workspace) · agent auto-approve (read-only)"])
        self.assertEqual([d.info.scope for d in docs],
                         [PermissionScope.PROJECT,
                          PermissionScope.PROJECT_LOCAL,
                          PermissionScope.PROJECT])
        for doc in docs:
            self.assertFalse(doc.info.editable)
            self.assertIsInstance(doc, _base.ReadOnlyRulesDocument)
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(p) for p in
                          (repo_settings, repo_local, vscode_ws)])
        # Repo-scope JSONC parses with the same allowed-URL reader…
        res = docs[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_URL_RULES)
        # …and the workspace settings with the VS Code agent reader.
        res = docs[2].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_VSCODE_RULES)


class TestToolApprovalsDocument(CopilotHomeCase):
    def setUp(self):
        super().setUp()
        self._write_json(self.perms_path, PERMISSIONS_CONFIG)

    def _doc(self):
        return self._docs()[LABEL_APPROVALS]

    def _reload(self):
        with open(self.perms_path) as f:
            return json.load(f)

    def test_read_rules_flattens_approvals_and_directories_in_order(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_APPROVAL_RULES)

    def test_malformed_shapes_are_skipped(self):
        self._write_json(self.perms_path, {"locations": {
            "/w": {"tool_approvals": [
                7,
                {"kind": 5},
                {"kind": "commands", "commandIdentifiers": ["git status", 9]},
                {"kind": "write"},
            ], "allowed_directories": ["/w/ok", 3]},
            "bad": "not-a-dict",
        }})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["tool-approval [w]: command git status",
                          "tool-approval [w]: write",
                          "allowed-directory [w]: /w/ok"])

    def test_non_dict_locations_reads_ok_and_empty(self):
        self._write_json(self.perms_path, {"locations": ["nope"]})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_empty_file_reads_ok_and_empty(self):
        with open(self.perms_path, "w") as f:
            f.write("")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_json_is_error(self):
        doc = self._doc()          # discover while the file is well-formed
        with open(self.perms_path, "w") as f:
            f.write("{ not json")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_write_approval_preserves_everything_else(self):
        res = self._doc().remove_rules(
            [PermissionRule("tool-approval [myrepo]: write")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 5)
        data = self._reload()
        loc = data["locations"]["/Users/dev/myrepo"]
        self.assertEqual(loc["tool_approvals"], [
            {"kind": "commands", "commandIdentifiers": ["git:*", "npm test"]},
            {"kind": "mcp", "serverName": "github",
             "toolName": "create_issue"}])
        # Sibling arrays, the other location, and unrelated keys survive.
        self.assertEqual(loc["allowed_directories"],
                         ["/Users/dev/myrepo/scripts"])
        self.assertEqual(data["locations"]["/Users/dev/other"],
                         PERMISSIONS_CONFIG["locations"]["/Users/dev/other"])
        self.assertEqual(data["version"], 1)

    def test_remove_allowed_directory_leaves_approvals_alone(self):
        res = self._doc().remove_rules([PermissionRule(
            "allowed-directory [myrepo]: /Users/dev/myrepo/scripts")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        data = self._reload()
        loc = data["locations"]["/Users/dev/myrepo"]
        self.assertEqual(loc["allowed_directories"], [])
        self.assertEqual(
            loc["tool_approvals"],
            PERMISSIONS_CONFIG["locations"]["/Users/dev/myrepo"]
            ["tool_approvals"])
        self.assertEqual(data["locations"]["/Users/dev/other"],
                         PERMISSIONS_CONFIG["locations"]["/Users/dev/other"])

    def test_remove_command_identifier_preserves_siblings(self):
        # Removing one identifier drops only that identifier from the shared
        # approval object; the sibling grant "npm test" survives.
        res = self._doc().remove_rules(
            [PermissionRule("tool-approval [myrepo]: command git:*")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        data = self._reload()
        loc = data["locations"]["/Users/dev/myrepo"]
        self.assertEqual(loc["tool_approvals"], [
            {"kind": "commands", "commandIdentifiers": ["npm test"]},
            {"kind": "write"},
            {"kind": "mcp", "serverName": "github",
             "toolName": "create_issue"}])

    def test_remove_last_command_identifier_drops_object(self):
        # Removing every identifier in an approval deletes the now-empty object.
        res = self._doc().remove_rules([
            PermissionRule("tool-approval [myrepo]: command git:*"),
            PermissionRule("tool-approval [myrepo]: command npm test")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        loc = self._reload()["locations"]["/Users/dev/myrepo"]
        self.assertEqual(loc["tool_approvals"], [
            {"kind": "write"},
            {"kind": "mcp", "serverName": "github",
             "toolName": "create_issue"}])

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc().remove_rules(
            [PermissionRule("tool-approval [myrepo]: command cargo build")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 6)
        self.assertEqual(self._reload(), PERMISSIONS_CONFIG)  # untouched

    def test_remove_refuses_symlink(self):
        target = os.path.join(self.dir, "target-permissions.json")
        self._write_json(target, PERMISSIONS_CONFIG)
        os.remove(self.perms_path)
        try:
            os.symlink(target, self.perms_path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        res = self._doc().remove_rules(
            [PermissionRule("tool-approval [myrepo]: write")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        with open(target) as f:
            self.assertEqual(json.load(f), PERMISSIONS_CONFIG)  # untouched


class TestAllowedUrlsDocument(CopilotHomeCase):
    def setUp(self):
        super().setUp()
        self._write_text(self.settings_path, SETTINGS_JSONC)

    def _doc(self):
        return self._docs()[LABEL_URLS]

    def test_rules_parse_through_comments_and_trailing_commas(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_URL_RULES)

    def test_protective_entries_are_never_surfaced(self):
        res = self._doc().read_rules()
        joined = " ".join(r.text for r in res.rules)
        self.assertNotIn("blocked.example", joined)   # deniedUrls
        self.assertNotIn("disableBypassPermissionsMode", joined)

    def test_removal_is_read_only_and_writes_nothing(self):
        with open(self.settings_path, "rb") as f:
            before = f.read()
        res = self._doc().remove_rules([PermissionRule("allowedUrl: *")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.settings_path, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_empty_file_reads_ok_and_empty(self):
        doc = self._doc()
        with open(self.settings_path, "w") as f:
            f.write("")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_json_is_error(self):
        doc = self._doc()
        with open(self.settings_path, "w") as f:
            f.write("{ not json")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())


class TestTrustedFoldersDocument(CopilotHomeCase):
    def setUp(self):
        super().setUp()
        self._write_json(self.config_path, CONFIG_STATE)

    def _doc(self):
        return self._docs()[LABEL_TRUST]

    def test_trusted_folders_surfaced_skipping_non_strings(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["trustedFolder: /",
                          "trustedFolder: /Users/dev/proj"])  # 42 skipped

    def test_missing_key_reads_ok_and_empty(self):
        self._write_json(self.config_path, {"lastBannerVersion": "1.0"})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_removal_is_read_only_and_writes_nothing(self):
        res = self._doc().remove_rules([PermissionRule("trustedFolder: /")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.config_path) as f:
            self.assertEqual(json.load(f), CONFIG_STATE)


class TestMcpServersDocument(CopilotHomeCase):
    def setUp(self):
        super().setUp()
        self._write_json(self.mcp_path, MCP_CONFIG)

    def _doc(self):
        return self._docs()[LABEL_MCP]

    def test_servers_surfaced_with_target_fallbacks(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_MCP_RULES)

    def test_non_dict_servers_reads_ok_and_empty(self):
        self._write_json(self.mcp_path, {"mcpServers": ["nope"]})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_removal_is_read_only_and_writes_nothing(self):
        res = self._doc().remove_rules(
            [PermissionRule("mcp server: github (gh-mcp-server)")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        with open(self.mcp_path) as f:
            self.assertEqual(json.load(f), MCP_CONFIG)


class TestVsCodeReader(unittest.TestCase):
    """The reader itself, on a temp file — independent of platform paths."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "settings.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _rules(self, text):
        with open(self.path, "w") as f:
            f.write(text)
        return copilot._vscode_reader(self.path)

    def test_full_settings_surface_expected_rules(self):
        self.assertEqual(self._rules(VSCODE_SETTINGS), EXPECTED_VSCODE_RULES)

    def test_global_auto_approve_requires_literal_true(self):
        self.assertEqual(
            self._rules('{"chat.tools.global.autoApprove": "true"}'), [])
        self.assertEqual(
            self._rules('{"chat.tools.global.autoApprove": false}'), [])

    def test_terminal_deny_and_object_deny_not_surfaced(self):
        rules = self._rules(json.dumps({
            "chat.tools.terminal.autoApprove": {
                "ok": True,
                "no": False,
                "obj-no": {"approve": False},
            }}))
        self.assertEqual(rules, ["terminal.autoApprove: ok"])

    def test_legacy_allow_list_true_entries_only(self):
        rules = self._rules(json.dumps({
            "github.copilot.chat.agent.terminal.allowList": {
                "bash": True, "rm": False}}))
        self.assertEqual(rules, ["terminal.allowList: bash"])

    def test_empty_file_yields_no_rules(self):
        self.assertEqual(self._rules(""), [])


class TestVsCodeUserDocument(CopilotHomeCase):
    def setUp(self):
        super().setUp()
        self._write_text(self.vscode_path, VSCODE_SETTINGS)

    def _doc(self):
        return self._docs()[LABEL_VSCODE]

    def test_rules_surface_through_discovered_document(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_VSCODE_RULES)

    def test_removal_is_read_only_and_writes_nothing(self):
        with open(self.vscode_path, "rb") as f:
            before = f.read()
        res = self._doc().remove_rules(
            [PermissionRule("chat.tools.global.autoApprove = true")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        with open(self.vscode_path, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_corrupt_settings_is_error(self):
        doc = self._doc()
        with open(self.vscode_path, "w") as f:
            f.write("{ not json")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)


class TestRiskClassification(CopilotHomeCase):
    """The dangerous fixture rules classify as the detectors intend."""

    def setUp(self):
        super().setUp()
        self._write_json(self.perms_path, PERMISSIONS_CONFIG)
        self._write_text(self.settings_path, SETTINGS_JSONC)
        self._write_json(self.config_path, CONFIG_STATE)
        self._write_text(self.vscode_path, VSCODE_SETTINGS)

    def _texts(self, label):
        res = self._docs()[label].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK, label)
        return [r.text for r in res.rules]

    def test_dangerous_rules_classify_as_expected(self):
        expectations = [
            (LABEL_APPROVALS, "tool-approval [myrepo]: write",
             RiskCategory.OVERBROAD),          # blanket write approval
            (LABEL_APPROVALS, "tool-approval [other]: read",
             RiskCategory.OVERBROAD),          # blanket read approval
            (LABEL_APPROVALS, "tool-approval [myrepo]: command git:*",
             RiskCategory.OVERBROAD),          # command-family wildcard
            (LABEL_URLS, "allowedUrl: *", RiskCategory.OVERBROAD),
            (LABEL_TRUST, "trustedFolder: /", RiskCategory.OVERBROAD),
            (LABEL_VSCODE, "chat.tools.global.autoApprove = true",
             RiskCategory.AUTONOMY),           # full approval bypass
            (LABEL_VSCODE, "terminal.allowList: bash",
             RiskCategory.OVERBROAD),          # shell-through-allowlist
        ]
        for label, text, category in expectations:
            with self.subTest(rule=text):
                self.assertIn(text, self._texts(label))
                self.assertIs(apply_detectors(text).category, category)

    def test_scoped_rules_stay_safe(self):
        benign = [
            (LABEL_APPROVALS, "tool-approval [myrepo]: command npm test"),
            (LABEL_URLS, "allowedUrl: https://docs.github.com"),
            (LABEL_TRUST, "trustedFolder: /Users/dev/proj"),
            (LABEL_VSCODE, "terminal.autoApprove: git status"),
        ]
        for label, text in benign:
            with self.subTest(rule=text):
                self.assertIn(text, self._texts(label))
                self.assertIs(apply_detectors(text).category,
                              RiskCategory.SAFE)


if __name__ == "__main__":
    unittest.main()
