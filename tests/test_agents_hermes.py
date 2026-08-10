"""Tests for the Hermes agent's read-only permission sources."""
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, hermes  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RuleReadStatus,
)

CONFIG = '''# Hermes agent configuration
model: hermes-4-405b
command_allowlist:
  - "rm -rf /tmp/scratch"
  - git push --force
approvals:
  mode: "off"
  cron_mode: approve
  deny:
    - shutdown -h now
delegation:
  subagent_auto_approve: true
'''

ENV = '''# Hermes runtime environment
HERMES_YOLO_MODE=1
GATEWAY_ALLOW_ALL_USERS=true
TELEGRAM_ALLOWED_USERS=111,222
SECRET_API_KEY=xyz
'''


def _discover(home):
    """Discover Hermes sources with every home indirection pinned to home."""
    with mock.patch.dict(os.environ, {"HERMES_HOME": home, "HOME": home,
                                      "USERPROFILE": home}):
        return hermes.discover_user_sources()


class TestHermesDiscovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_no_files_discovers_nothing(self):
        self.assertEqual(_discover(self.dir), ())

    def test_discovers_config_and_env_in_order(self):
        for name, body in (("config.yaml", CONFIG), (".env", ENV)):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write(body)
        docs = _discover(self.dir)
        self.assertEqual([os.path.basename(d.info.path) for d in docs],
                         ["config.yaml", ".env"])
        for doc in docs:
            self.assertIsInstance(doc, _base.ReadOnlyRulesDocument)
            self.assertFalse(doc.info.editable)
            self.assertIs(doc.info.scope, PermissionScope.USER)
            self.assertIs(doc.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)
            self.assertIn("read-only", doc.info.label)

    def test_config_only_yields_single_document(self):
        with open(os.path.join(self.dir, "config.yaml"), "w") as f:
            f.write(CONFIG)
        docs = _discover(self.dir)
        self.assertEqual([os.path.basename(d.info.path) for d in docs],
                         ["config.yaml"])

    def test_default_home_used_when_hermes_home_unset(self):
        home = os.path.join(self.dir, "home")
        os.makedirs(os.path.join(home, ".hermes"))
        with open(os.path.join(home, ".hermes", "config.yaml"), "w") as f:
            f.write(CONFIG)
        with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home},
                             clear=True):
            docs = hermes.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertEqual(
            os.path.realpath(docs[0].info.path),
            os.path.realpath(os.path.join(home, ".hermes", "config.yaml")))


class TestHermesConfigRules(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.yaml")
        with open(self.path, "w") as f:
            f.write(CONFIG)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _doc(self):
        docs = _discover(self.dir)
        self.assertEqual(len(docs), 1)   # only config.yaml exists
        return docs[0]

    def test_read_rules_surfaces_expected_grants(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["command_allowlist: rm -rf /tmp/scratch",
                          "command_allowlist: git push --force",
                          "approvals.mode = off",
                          "approvals.cron_mode = approve",
                          "delegation.subagent_auto_approve = true"])

    def test_protective_deny_list_is_not_surfaced(self):
        res = self._doc().read_rules()
        for rule in res.rules:
            self.assertNotIn("deny", rule.text)
            self.assertNotIn("shutdown", rule.text)

    def test_non_string_allowlist_entries_are_skipped(self):
        with open(self.path, "w") as f:
            f.write("command_allowlist:\n  - 42\n  - true\n  - ls -la\n")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["command_allowlist: ls -la"])

    def test_absent_settings_yield_no_rules(self):
        with open(self.path, "w") as f:
            f.write("model: hermes-4-405b\napprovals:\n  mode: strict\n"
                    "delegation:\n  subagent_auto_approve: false\n")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_empty_config_is_ok_with_no_rules(self):
        with open(self.path, "w") as f:
            f.write("")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_garbage_config_degrades_to_no_rules_not_invented(self):
        with open(self.path, "w") as f:
            f.write("{ this is: not [ block yaml\nallow: [flow, seq]\n")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_missing_file_after_discovery_is_error(self):
        doc = self._doc()
        os.remove(self.path)
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only_and_writes_nothing(self):
        with open(self.path, "rb") as f:
            before = f.read()
        res = self._doc().remove_rules(
            [PermissionRule("command_allowlist: git push --force")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)


class TestHermesEnvRules(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, ".env")
        with open(self.path, "w") as f:
            f.write(ENV)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _doc(self):
        docs = _discover(self.dir)
        self.assertEqual(len(docs), 1)   # only .env exists
        return docs[0]

    def test_read_rules_surfaces_policy_keys_only(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["env: HERMES_YOLO_MODE=1",
                          "env: GATEWAY_ALLOW_ALL_USERS=true",
                          "env: TELEGRAM_ALLOWED_USERS = <2 authorized id(s)>"])

    def test_allowed_user_ids_never_appear_only_the_count(self):
        res = self._doc().read_rules()
        surfaced = "\n".join([r.text for r in res.rules] + [str(res.message)])
        self.assertNotIn("111", surfaced)
        self.assertNotIn("222", surfaced)
        self.assertIn("<2 authorized id(s)>",
                      [r.text for r in res.rules][-1])

    def test_secret_keys_and_values_never_surface(self):
        res = self._doc().read_rules()
        surfaced = "\n".join([r.text for r in res.rules] + [str(res.message)])
        self.assertNotIn("SECRET_API_KEY", surfaced)
        self.assertNotIn("xyz", surfaced)

    def test_disabled_or_empty_policy_values_not_surfaced(self):
        with open(self.path, "w") as f:
            f.write("HERMES_YOLO_MODE=0\nGATEWAY_ALLOW_ALL_USERS=false\n"
                    "TELEGRAM_ALLOWED_USERS=\n")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_quoted_values_comments_and_junk_lines_handled(self):
        with open(self.path, "w") as f:
            f.write('# comment\n\nnot a kv line\nHERMES_YOLO_MODE="true"\n'
                    'DISCORD_ALLOWED_USERS=111, 222 ,\n')
        res = self._doc().read_rules()
        self.assertEqual([r.text for r in res.rules],
                         ["env: HERMES_YOLO_MODE=1",
                          "env: DISCORD_ALLOWED_USERS = <2 authorized id(s)>"])

    def test_empty_env_file_is_ok_with_no_rules(self):
        with open(self.path, "w") as f:
            f.write("")
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_missing_file_after_discovery_is_error(self):
        doc = self._doc()
        os.remove(self.path)
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only_and_writes_nothing(self):
        with open(self.path, "rb") as f:
            before = f.read()
        res = self._doc().remove_rules(
            [PermissionRule("env: HERMES_YOLO_MODE=1")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)


if __name__ == "__main__":
    unittest.main()


class UnquotedOffRegression(unittest.TestCase):
    """YAML 1.1: unquoted `off` parses as False — must still surface (bug fix)."""

    def test_unquoted_mode_off_surfaces(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.yaml"), "w") as f:
                f.write("approvals:\n  mode: off\n")
            with mock.patch.dict(os.environ, {"HERMES_HOME": tmp}):
                docs = hermes.discover_user_sources()
            texts = [r.text for d in docs for r in d.read_rules().rules]
            self.assertIn("approvals.mode = off", texts)
