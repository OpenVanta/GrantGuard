"""Tests for the Cursor agent permission sources (CLI + IDE surfaces)."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import cursor  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RuleReadStatus,
)

CLI_CONFIG = {
    "permissions": {
        "allow": ["Shell(git)", "Read(src/**)", "Mcp(linear:create_issue)"],
        "deny": ["Shell(rm -rf *)"],
    },
    "approvalMode": "auto",
    "sandbox": {"networkAccess": "allow_all", "mode": "disabled"},
    "webFetchDomainAllowlist": ["docs.cursor.com", 42],
    "editor": {"vimMode": True},
    "accessToken": "cur_abcdef123456",
}

PERMISSIONS = {
    "terminalAllowlist": ["git", "npm run build"],
    "mcpAllowlist": ["linear:create_issue"],
    "autoRun": {
        "allow_instructions": ["fix lint errors automatically"],
        "deny_instructions": ["never touch prod"],
    },
    "version": 3,
}


def _user_docs(home):
    with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}):
        return cursor.discover_user_sources()


def _by_label(docs):
    return {d.info.label: d for d in docs}


class CursorDirCase(unittest.TestCase):
    """Shared tempdir acting as $HOME with a ~/.cursor directory."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cursor_dir = os.path.join(self.dir, ".cursor")
        os.makedirs(self.cursor_dir)
        self.cli_path = os.path.join(self.cursor_dir, "cli-config.json")
        self.perms_path = os.path.join(self.cursor_dir, "permissions.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, path, data):
        with open(path, "w") as f:
            json.dump(data, f)

    def _docs(self):
        return _by_label(_user_docs(self.dir))


class TestUserDiscovery(CursorDirCase):
    def test_no_cursor_files_discovers_nothing(self):
        empty_home = os.path.join(self.dir, "elsewhere")
        os.makedirs(empty_home)
        self.assertEqual(_user_docs(empty_home), ())
        # A bare ~/.cursor dir with no config files also yields nothing.
        self.assertEqual(_user_docs(self.dir), ())

    def test_full_home_discovers_five_documents(self):
        self._write(self.cli_path, CLI_CONFIG)
        self._write(self.perms_path, PERMISSIONS)
        docs = _user_docs(self.dir)
        self.assertEqual(
            [d.info.label for d in docs],
            ["Cursor · CLI allowlist",
             "Cursor · CLI policy (read-only)",
             "Cursor · terminal allowlist",
             "Cursor · MCP allowlist",
             "Cursor · auto-run instructions (read-only)"])
        self.assertEqual([d.info.editable for d in docs],
                         [True, False, True, True, False])
        for d in docs:
            self.assertIs(d.info.scope, PermissionScope.USER)
            self.assertIs(d.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(self.cli_path)] * 2
                         + [os.path.realpath(self.perms_path)] * 3)

    def test_cli_config_only_discovers_allowlist_and_policy(self):
        self._write(self.cli_path, CLI_CONFIG)
        docs = _user_docs(self.dir)
        self.assertEqual([d.info.label for d in docs],
                         ["Cursor · CLI allowlist",
                          "Cursor · CLI policy (read-only)"])

    def test_permissions_only_discovers_three_documents(self):
        self._write(self.perms_path, PERMISSIONS)
        docs = _user_docs(self.dir)
        self.assertEqual([d.info.label for d in docs],
                         ["Cursor · terminal allowlist",
                          "Cursor · MCP allowlist",
                          "Cursor · auto-run instructions (read-only)"])


class TestProjectDiscovery(CursorDirCase):
    def test_absent_project_dir_discovers_nothing(self):
        self.assertEqual(cursor.discover_project_sources(
            os.path.join(self.dir, "no-such-repo")), ())

    def test_project_discovery_uses_cli_json_name(self):
        root = os.path.join(self.dir, "repo")
        base = os.path.join(root, ".cursor")
        os.makedirs(base)
        # cli-config.json is the USER-scope name — ignored at project scope.
        self._write(os.path.join(base, "cli-config.json"), CLI_CONFIG)
        self.assertEqual(cursor.discover_project_sources(root), ())
        self._write(os.path.join(base, "cli.json"), CLI_CONFIG)
        self._write(os.path.join(base, "permissions.json"), PERMISSIONS)
        docs = cursor.discover_project_sources(root)
        self.assertEqual(
            [d.info.label for d in docs],
            ["Cursor (project) · CLI allowlist",
             "Cursor (project) · CLI policy (read-only)",
             "Cursor (project) · terminal allowlist",
             "Cursor (project) · MCP allowlist",
             "Cursor (project) · auto-run instructions (read-only)"])
        for d in docs:
            self.assertIs(d.info.scope, PermissionScope.PROJECT)
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(os.path.join(base, "cli.json")))


class TestCliAllowlistDocument(CursorDirCase):
    def setUp(self):
        super().setUp()
        self._write(self.cli_path, CLI_CONFIG)

    def _doc(self):
        return self._docs()["Cursor · CLI allowlist"]

    def test_read_rules_are_raw_patterns(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["Shell(git)", "Read(src/**)",
                          "Mcp(linear:create_issue)"])

    def test_read_rules_skips_non_string_entries(self):
        self._write(self.cli_path,
                    {"permissions": {"allow": ["Shell(git)", 7, None]}})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["Shell(git)"])

    def test_read_rules_empty_file_is_ok_and_empty(self):
        doc = self._doc()          # discover while the file is well-formed
        with open(self.cli_path, "w") as f:
            f.write("")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_corrupt_json_is_error(self):
        doc = self._doc()
        with open(self.cli_path, "w") as f:
            f.write("{ not json")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_rewrites_surgically_preserving_unrelated_keys(self):
        res = self._doc().remove_rules([PermissionRule("Shell(git)")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 2)
        with open(self.cli_path) as f:
            data = json.load(f)
        self.assertEqual(data["permissions"]["allow"],
                         ["Read(src/**)", "Mcp(linear:create_issue)"])
        # Everything unrelated to the allow array survives the rewrite.
        self.assertEqual(data["permissions"]["deny"], ["Shell(rm -rf *)"])
        self.assertEqual(data["approvalMode"], "auto")
        self.assertEqual(data["accessToken"], "cur_abcdef123456")
        self.assertEqual(data["editor"], {"vimMode": True})

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc().remove_rules([PermissionRule("Shell(nope)")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 3)
        with open(self.cli_path) as f:
            self.assertEqual(json.load(f), CLI_CONFIG)  # byte-for-byte intent

    def test_remove_refuses_symlink(self):
        link_base = os.path.join(self.dir, "linked")
        os.makedirs(link_base)
        link = os.path.join(link_base, "cli-config.json")
        try:
            os.symlink(self.cli_path, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        docs = cursor._cli_documents(link_base, PermissionScope.USER,
                                     "Cursor", "cli-config.json")
        res = docs[0].remove_rules([PermissionRule("Shell(git)")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        with open(self.cli_path) as f:
            self.assertEqual(len(json.load(f)["permissions"]["allow"]), 3)


class TestCliPolicyDocument(CursorDirCase):
    def setUp(self):
        super().setUp()
        self._write(self.cli_path, CLI_CONFIG)

    def _doc(self):
        return self._docs()["Cursor · CLI policy (read-only)"]

    def test_policy_rules_surfaced(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["approvalMode = auto",
                          "sandbox.networkAccess = allow_all",
                          "sandbox.mode = disabled",
                          "WebFetch(docs.cursor.com)"])  # 42 skipped

    def test_safe_defaults_produce_no_rules(self):
        self._write(self.cli_path,
                    {"approvalMode": "allowlist",
                     "sandbox": {"networkAccess": "restricted",
                                 "mode": "enabled"}})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_json_is_error(self):
        doc = self._doc()
        with open(self.cli_path, "w") as f:
            f.write("{ not json")
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)

    def test_removal_is_read_only_and_writes_nothing(self):
        res = self._doc().remove_rules([PermissionRule("approvalMode = auto")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.cli_path) as f:
            self.assertEqual(json.load(f), CLI_CONFIG)


class TestPermissionsDocument(CursorDirCase):
    def setUp(self):
        super().setUp()
        self._write(self.perms_path, PERMISSIONS)

    def test_terminal_rules_render_shell_prefix(self):
        res = self._docs()["Cursor · terminal allowlist"].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["Shell: git", "Shell: npm run build"])

    def test_mcp_rules_render_mcp_prefix(self):
        res = self._docs()["Cursor · MCP allowlist"].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["Mcp: linear:create_issue"])

    def test_autorun_rules_render_read_only_prefix(self):
        res = self._docs()[
            "Cursor · auto-run instructions (read-only)"].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["autoRun.allow: fix lint errors automatically"])

    def test_missing_autorun_key_reads_ok_and_empty(self):
        self._write(self.perms_path, {"terminalAllowlist": ["git"]})
        res = self._docs()[
            "Cursor · auto-run instructions (read-only)"].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_remove_shell_rule_unrenders_to_raw_entry(self):
        # The surfaced text is "Shell: git"; the file stores raw "git".
        res = self._docs()["Cursor · terminal allowlist"].remove_rules(
            [PermissionRule("Shell: git")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 1)
        with open(self.perms_path) as f:
            data = json.load(f)
        self.assertEqual(data["terminalAllowlist"], ["npm run build"])
        # Sibling arrays and unrelated keys are untouched.
        self.assertEqual(data["mcpAllowlist"], ["linear:create_issue"])
        self.assertEqual(data["autoRun"], PERMISSIONS["autoRun"])
        self.assertEqual(data["version"], 3)

    def test_remove_mcp_rule_round_trip(self):
        res = self._docs()["Cursor · MCP allowlist"].remove_rules(
            [PermissionRule("Mcp: linear:create_issue")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.remaining, 0)
        with open(self.perms_path) as f:
            data = json.load(f)
        self.assertEqual(data["mcpAllowlist"], [])
        self.assertEqual(data["terminalAllowlist"], ["git", "npm run build"])

    def test_foreign_prefix_does_not_match_raw_entry(self):
        # "Mcp: git" via the terminal doc must NOT strip to raw "git".
        res = self._docs()["Cursor · terminal allowlist"].remove_rules(
            [PermissionRule("Mcp: git")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        with open(self.perms_path) as f:
            self.assertEqual(json.load(f)["terminalAllowlist"],
                             ["git", "npm run build"])

    def test_autorun_removal_is_read_only(self):
        res = self._docs()[
            "Cursor · auto-run instructions (read-only)"].remove_rules(
            [PermissionRule("autoRun.allow: fix lint errors automatically")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        with open(self.perms_path) as f:
            self.assertEqual(json.load(f), PERMISSIONS)

    def test_corrupt_permissions_json_is_error_for_all_documents(self):
        docs = self._docs()
        with open(self.perms_path, "w") as f:
            f.write("{ not json")
        for label in ("Cursor · terminal allowlist",
                      "Cursor · MCP allowlist",
                      "Cursor · auto-run instructions (read-only)"):
            res = docs[label].read_rules()
            self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO, label)
            self.assertEqual(res.rules, ())


if __name__ == "__main__":
    unittest.main()
