"""Tests for the Pi agent permission sources (project trust + settings)."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, pi  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionDocumentInfo, PermissionRule, PermissionScope,
    RemovalStatus, RuleReadStatus,
)

TRUST_FIXTURE = {
    "/Users/alice/oss": True,
    "/Users/alice/projects/api": True,
    "/Users/alice/projects/sketchy-clone": False,
}

SETTINGS_FIXTURE = {
    "defaultProjectTrust": "always",
    "packages": ["npm:@pi/tools", "git:earendil-works/helpers"],
    "extensions": ["~/.pi/extensions/linter.ts"],
    "skills": ["code-review"],
    "theme": "dark",
    "model": {"provider": "anthropic"},
}


def _doc(path, extract, editable=True, label="Pi test"):
    return _base.MappedJsonGrantDocument(PermissionDocumentInfo(
        path=path, scope=PermissionScope.USER,
        discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
        label=label, editable=editable), extract)


class TestDiscovery(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.agent_dir = os.path.join(self.home, ".pi", "agent")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.home, ignore_errors=True)

    def _discover(self):
        with mock.patch.dict(os.environ, {"HOME": self.home,
                                          "USERPROFILE": self.home}):
            return pi.discover_user_sources()

    def _write(self, name, payload):
        os.makedirs(self.agent_dir, exist_ok=True)
        path = os.path.join(self.agent_dir, name)
        with open(path, "w") as f:
            json.dump(payload, f)
        return path

    def test_absent_agent_dir_discovers_nothing(self):
        self.assertEqual(self._discover(), ())

    def test_trust_file_discovered_as_editable_user_doc(self):
        path = self._write("trust.json", TRUST_FIXTURE)
        docs = self._discover()
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.MappedJsonGrantDocument)
        self.assertEqual(docs[0].info.path, path)
        self.assertEqual(docs[0].info.label, "Pi · project trust")
        self.assertIs(docs[0].info.scope, PermissionScope.USER)
        self.assertIs(docs[0].info.discovered_by,
                      DiscoveryMethod.PRECEDENCE_CHAIN)
        self.assertTrue(docs[0].info.editable)

    def test_settings_file_discovered_as_editable_user_doc(self):
        path = self._write("settings.json", SETTINGS_FIXTURE)
        docs = self._discover()
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].info.path, path)
        self.assertEqual(docs[0].info.label, "Pi · settings grants")
        self.assertTrue(docs[0].info.editable)

    def test_both_files_discovered_trust_first(self):
        self._write("trust.json", TRUST_FIXTURE)
        self._write("settings.json", SETTINGS_FIXTURE)
        docs = self._discover()
        self.assertEqual([d.info.label for d in docs],
                         ["Pi · project trust", "Pi · settings grants"])

    def test_discovered_docs_read_real_rules(self):
        self._write("trust.json", TRUST_FIXTURE)
        res = self._discover()[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["trust: /Users/alice/oss = true",
                          "trust: /Users/alice/projects/api = true"])


class TestTrustDocument(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "trust.json")
        self._write(TRUST_FIXTURE)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, payload):
        with open(self.path, "w") as f:
            json.dump(payload, f)

    def _load(self):
        with open(self.path) as f:
            return json.load(f)

    def _doc(self, editable=True):
        return _doc(self.path, pi._trust_extract, editable=editable)

    def test_read_rules_surfaces_only_true_entries_sorted(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["trust: /Users/alice/oss = true",
                          "trust: /Users/alice/projects/api = true"])

    def test_read_rules_ignores_truthy_non_boolean_values(self):
        self._write({"/a": 1, "/b": "true", "/c": True})
        res = self._doc().read_rules()
        self.assertEqual([r.text for r in res.rules], ["trust: /c = true"])

    def test_read_rules_empty_file_is_ok_with_no_rules(self):
        with open(self.path, "w") as f:
            f.write("")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_corrupt_json_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_read_rules_missing_file_is_error(self):
        res = _doc(os.path.join(self.dir, "nope.json"),
                   pi._trust_extract).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)

    def test_remove_deletes_exactly_the_grant_key(self):
        res = self._doc().remove_rules(
            [PermissionRule("trust: /Users/alice/projects/api = true")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 1)
        self.assertFalse(res.had_secret)
        self.assertEqual(self._load(), {
            "/Users/alice/oss": True,
            "/Users/alice/projects/sketchy-clone": False,  # deny preserved
        })

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc().remove_rules([PermissionRule("trust: /nope = true")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(self._load(), TRUST_FIXTURE)

    def test_remove_on_readonly_doc_is_read_only_and_writes_nothing(self):
        res = self._doc(editable=False).remove_rules(
            [PermissionRule("trust: /Users/alice/oss = true")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        self.assertEqual(self._load(), TRUST_FIXTURE)

    def test_remove_refuses_symlink(self):
        link = os.path.join(self.dir, "trust-link.json")
        try:
            os.symlink(self.path, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        res = _doc(link, pi._trust_extract).remove_rules(
            [PermissionRule("trust: /Users/alice/oss = true")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        self.assertEqual(self._load(), TRUST_FIXTURE)


class TestSettingsDocument(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "settings.json")
        self._write(SETTINGS_FIXTURE)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, payload):
        with open(self.path, "w") as f:
            json.dump(payload, f)

    def _load(self):
        with open(self.path) as f:
            return json.load(f)

    def _doc(self, editable=True):
        return _doc(self.path, pi._settings_extract, editable=editable)

    def test_read_rules_surfaces_default_trust_then_load_arrays(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], [
            "defaultProjectTrust = always",
            "package: npm:@pi/tools",
            "package: git:earendil-works/helpers",
            "extension: ~/.pi/extensions/linter.ts",
            "skill: code-review",
        ])

    def test_read_rules_non_always_default_trust_not_surfaced(self):
        self._write({"defaultProjectTrust": "ask", "skills": ["code-review"]})
        res = self._doc().read_rules()
        self.assertEqual([r.text for r in res.rules], ["skill: code-review"])

    def test_read_rules_skips_non_string_array_entries_and_null_arrays(self):
        self._write({"packages": ["ok", 42, {"name": "obj"}],
                     "extensions": None})
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["package: ok"])

    def test_read_rules_corrupt_json_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_array_entry_preserves_all_unrelated_keys(self):
        res = self._doc().remove_rules(
            [PermissionRule("package: npm:@pi/tools")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 4)
        data = self._load()
        self.assertEqual(data["packages"], ["git:earendil-works/helpers"])
        self.assertEqual(data["defaultProjectTrust"], "always")
        self.assertEqual(data["extensions"], ["~/.pi/extensions/linter.ts"])
        self.assertEqual(data["skills"], ["code-review"])
        self.assertEqual(data["theme"], "dark")
        self.assertEqual(data["model"], {"provider": "anthropic"})

    def test_remove_default_trust_deletes_only_that_key(self):
        res = self._doc().remove_rules(
            [PermissionRule("defaultProjectTrust = always")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        data = self._load()
        self.assertNotIn("defaultProjectTrust", data)
        self.assertEqual(data["packages"],
                         ["npm:@pi/tools", "git:earendil-works/helpers"])
        self.assertEqual(data["theme"], "dark")

    def test_remove_multiple_grants_in_one_call(self):
        res = self._doc().remove_rules([
            PermissionRule("defaultProjectTrust = always"),
            PermissionRule("skill: code-review"),
        ])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 2)
        self.assertEqual(res.remaining, 3)
        data = self._load()
        self.assertNotIn("defaultProjectTrust", data)
        self.assertEqual(data["skills"], [])
        self.assertEqual(data["extensions"], ["~/.pi/extensions/linter.ts"])

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc().remove_rules([PermissionRule("package: absent")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(self._load(), SETTINGS_FIXTURE)

    def test_remove_on_readonly_doc_is_read_only_and_writes_nothing(self):
        res = self._doc(editable=False).remove_rules(
            [PermissionRule("skill: code-review")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(self._load(), SETTINGS_FIXTURE)


if __name__ == "__main__":
    unittest.main()
