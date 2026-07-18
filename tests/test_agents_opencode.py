"""Tests for OpenCode permission discovery, rule parsing, and removal."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, opencode  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    PermissionRule, PermissionScope, RemovalStatus, RuleReadStatus,
)

USER_CONFIG = {
    "$schema": "https://opencode.ai/config.json",
    "model": "anthropic/claude-sonnet-4-5",
    "permission": {
        "bash": {
            "git status": "allow",
            "git push *": "allow",
            "rm -rf *": "deny",
            "terraform *": "ask",
        },
        "edit": "allow",
        "webfetch": "deny",
    },
    "agent": {
        "build": {"permission": {"bash": "allow"}},
        "plan": {"permission": "allow"},
    },
}

EXPECTED_RULES = [
    "permission.bash: git status = allow",
    "permission.bash: git push * = allow",
    "permission.edit = allow",
    "agent.build.permission.bash = allow",
    "agent.plan.permission = allow",
]

JSONC_TEXT = """\
// OpenCode config with comments — must stay read-only.
{
  "$schema": "https://opencode.ai/config.json", // schema pin
  "permission": {
    "bash": {
      "git push *": "allow", /* risky standing grant */
      "rm -rf *": "deny",
    },
    "edit": "allow",
  },
  "agent": {
    "plan": {"permission": "allow"},
  },
}
"""

JSONC_EXPECTED_RULES = [
    "permission.bash: git push * = allow",
    "permission.edit = allow",
    "agent.plan.permission = allow",
]


class TestUserDiscovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.xdg = os.path.join(self.dir, "xdg")
        self.programdata = os.path.join(self.dir, "programdata")
        env = mock.patch.dict(os.environ, {
            "HOME": self.dir, "USERPROFILE": self.dir,
            "XDG_CONFIG_HOME": self.xdg, "ProgramData": self.programdata})
        env.start()
        self.addCleanup(env.stop)
        # Pin the managed-config branch to the (patched) Windows ProgramData
        # path so the real /Library or /etc is never consulted.
        plat = mock.patch.object(opencode.platform, "system",
                                 return_value="Windows")
        plat.start()
        self.addCleanup(plat.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write_user(self, name="opencode.json", data=None, text=None):
        cfg_dir = os.path.join(self.xdg, "opencode")
        os.makedirs(cfg_dir, exist_ok=True)
        path = os.path.join(cfg_dir, name)
        with open(path, "w") as f:
            if text is not None:
                f.write(text)
            else:
                json.dump(USER_CONFIG if data is None else data, f)
        return path

    def test_absent_config_discovers_nothing(self):
        self.assertEqual(opencode.discover_user_sources(), ())

    def test_user_json_discovered_editable(self):
        path = self._write_user()
        docs = opencode.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.MappedJsonGrantDocument)
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(path))
        self.assertIs(docs[0].info.scope, PermissionScope.USER)
        self.assertEqual(docs[0].info.label, "OpenCode")
        self.assertTrue(docs[0].info.editable)

    def test_user_jsonc_discovered_read_only_but_rules_parse(self):
        self._write_user(name="opencode.jsonc", text=JSONC_TEXT)
        docs = opencode.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.ReadOnlyRulesDocument)
        self.assertFalse(docs[0].info.editable)
        self.assertEqual(docs[0].info.label, "OpenCode (jsonc · read-only)")
        res = docs[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], JSONC_EXPECTED_RULES)

    def test_json_and_jsonc_both_discovered_json_first(self):
        self._write_user()
        self._write_user(name="opencode.jsonc", text=JSONC_TEXT)
        docs = opencode.discover_user_sources()
        self.assertEqual([d.info.editable for d in docs], [True, False])
        self.assertTrue(docs[0].info.path.endswith(".json"))
        self.assertTrue(docs[1].info.path.endswith(".jsonc"))

    def test_managed_config_is_enterprise_read_only(self):
        managed_dir = os.path.join(self.programdata, "opencode")
        os.makedirs(managed_dir)
        with open(os.path.join(managed_dir, "opencode.json"), "w") as f:
            json.dump({"permission": {"edit": "allow"}}, f)
        docs = opencode.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.ReadOnlyRulesDocument)
        self.assertIs(docs[0].info.scope, PermissionScope.ENTERPRISE)
        self.assertFalse(docs[0].info.editable)
        self.assertEqual(docs[0].info.label, "OpenCode (managed · read-only)")
        res = docs[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["permission.edit = allow"])


class TestProjectDiscovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_absent_root_discovers_nothing(self):
        self.assertEqual(opencode.discover_project_sources(self.dir), ())

    def test_finds_root_and_dot_opencode_locations(self):
        root_cfg = os.path.join(self.dir, "opencode.json")
        with open(root_cfg, "w") as f:
            json.dump(USER_CONFIG, f)
        nested_dir = os.path.join(self.dir, ".opencode")
        os.makedirs(nested_dir)
        nested_cfg = os.path.join(nested_dir, "opencode.json")
        with open(nested_cfg, "w") as f:
            json.dump(USER_CONFIG, f)
        docs = opencode.discover_project_sources(self.dir)
        self.assertEqual([os.path.realpath(d.info.path) for d in docs],
                         [os.path.realpath(root_cfg),
                          os.path.realpath(nested_cfg)])
        for doc in docs:
            self.assertIs(doc.info.scope, PermissionScope.PROJECT)
            self.assertEqual(doc.info.label, "OpenCode (project)")
            self.assertTrue(doc.info.editable)

    def test_project_jsonc_is_read_only(self):
        nested_dir = os.path.join(self.dir, ".opencode")
        os.makedirs(nested_dir)
        with open(os.path.join(nested_dir, "opencode.jsonc"), "w") as f:
            f.write(JSONC_TEXT)
        docs = opencode.discover_project_sources(self.dir)
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.ReadOnlyRulesDocument)
        self.assertFalse(docs[0].info.editable)


class TestReadRules(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "opencode.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _doc(self, data=None, text=None):
        with open(self.path, "w") as f:
            if text is not None:
                f.write(text)
            else:
                json.dump(USER_CONFIG if data is None else data, f)
        docs = opencode.discover_project_sources(self.dir)
        self.assertEqual(len(docs), 1)
        return docs[0]

    def test_read_rules_flattens_all_allow_forms_in_order(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], EXPECTED_RULES)

    def test_blanket_string_permission_forms(self):
        res = self._doc(data={"permission": "allow"}).read_rules()
        self.assertEqual([r.text for r in res.rules], ["permission = allow"])
        res = self._doc(data={"permission": "ask"}).read_rules()
        self.assertEqual(res.rules, ())  # protective, not a standing grant

    def test_non_dict_permission_and_agent_shapes_ignored(self):
        res = self._doc(data={"permission": ["allow"],
                              "agent": {"plan": "allow", "build": 7}}).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_empty_file_reads_ok_with_no_rules(self):
        res = self._doc(text="").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_json_is_error(self):
        res = self._doc(text="{ not json").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())


class TestJsoncReadOnly(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "opencode.jsonc")
        with open(self.path, "w") as f:
            f.write(JSONC_TEXT)
        docs = opencode.discover_project_sources(self.dir)
        self.assertEqual(len(docs), 1)
        self.doc = docs[0]

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_rules_parse_through_comments_and_trailing_commas(self):
        res = self.doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], JSONC_EXPECTED_RULES)

    def test_remove_is_read_only_and_file_untouched(self):
        with open(self.path, "rb") as f:
            before = f.read()
        res = self.doc.remove_rules(
            [PermissionRule("permission.bash: git push * = allow")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)


class TestRemoval(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "opencode.json")
        with open(self.path, "w") as f:
            json.dump(USER_CONFIG, f)
        docs = opencode.discover_project_sources(self.dir)
        self.assertEqual(len(docs), 1)
        self.doc = docs[0]

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _reload(self):
        with open(self.path) as f:
            return json.load(f)

    def test_pattern_removal_preserves_protective_and_unrelated_keys(self):
        res = self.doc.remove_rules(
            [PermissionRule("permission.bash: git push * = allow")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 4)
        data = self._reload()
        self.assertEqual(data["permission"]["bash"],
                         {"git status": "allow", "rm -rf *": "deny",
                          "terraform *": "ask"})
        self.assertEqual(data["permission"]["edit"], "allow")
        self.assertEqual(data["permission"]["webfetch"], "deny")
        self.assertEqual(data["$schema"], "https://opencode.ai/config.json")
        self.assertEqual(data["model"], "anthropic/claude-sonnet-4-5")
        self.assertEqual(data["agent"], USER_CONFIG["agent"])

    def test_per_tool_removal_leaves_pattern_map_alone(self):
        res = self.doc.remove_rules([PermissionRule("permission.edit = allow")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        data = self._reload()
        self.assertNotIn("edit", data["permission"])
        self.assertEqual(data["permission"]["bash"],
                         USER_CONFIG["permission"]["bash"])

    def test_agent_override_removals(self):
        res = self.doc.remove_rules([
            PermissionRule("agent.plan.permission = allow"),
            PermissionRule("agent.build.permission.bash = allow"),
        ])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 2)
        data = self._reload()
        self.assertNotIn("permission", data["agent"]["plan"])
        self.assertNotIn("bash", data["agent"]["build"]["permission"])
        self.assertEqual(data["permission"], USER_CONFIG["permission"])

    def test_blanket_permission_removal(self):
        with open(self.path, "w") as f:
            json.dump({"permission": "allow", "model": "x"}, f)
        res = self.doc.remove_rules([PermissionRule("permission = allow")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        data = self._reload()
        self.assertNotIn("permission", data)
        self.assertEqual(data["model"], "x")

    def test_remove_nonmatching_is_no_changes(self):
        res = self.doc.remove_rules([PermissionRule("permission.nope = allow")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 5)
        self.assertEqual(self._reload(), USER_CONFIG)

    def test_remove_refuses_symlink(self):
        target = os.path.join(self.dir, "target.json")
        with open(target, "w") as f:
            json.dump(USER_CONFIG, f)
        proj = os.path.join(self.dir, "proj")
        os.makedirs(proj)
        try:
            os.symlink(target, os.path.join(proj, "opencode.json"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        docs = opencode.discover_project_sources(proj)
        self.assertEqual(len(docs), 1)
        res = docs[0].remove_rules(
            [PermissionRule("permission.bash: git push * = allow")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        with open(target) as f:
            self.assertEqual(json.load(f), USER_CONFIG)  # untouched


if __name__ == "__main__":
    unittest.main()
