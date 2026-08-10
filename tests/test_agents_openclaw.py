"""Tests for OpenClaw discovery, JSONC config parsing, and exec approvals."""
import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base, openclaw  # noqa: E402
from grantguard.core.detectors import apply_detectors  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionRule, PermissionScope, RemovalStatus,
    RiskCategory, RuleReadStatus,
)

# Sensitive values that must never surface in rule text.
SENDER_IDS = ("usr_8842197361", "usr_5521098447", "tg_991827364")
GATEWAY_TOKEN = "gw-secret-token-0f9e8d7c6b5a"
SOCKET_TOKEN = "sock-token-77aa88bb99cc"

CONFIG_TEXT = """\
// OpenClaw gateway + agent config — JSON5-ish, surfaced read-only.
{
  "tools": {
    "exec": {
      "security": "full", // unrestricted shell — also the code default
      "ask": "off",
    },
    "elevated": {
      "enabled": true,
      /* sender ids surface as a count, never verbatim */
      "allowFrom": {
        "discord": ["%s", "%s"],
        "telegram": ["%s"],
      },
    },
    "allow": ["exec", "browser", 42],
    "deny": ["gateway.admin"],
    "fs": {"workspaceOnly": false},
  },
  "channels": {
    "discord": {"dmPolicy": "open", "groupPolicy": "allowlist"},
    "telegram": {"dmPolicy": "pairing"},
  },
  "gateway": {
    "auth": {"mode": "none", "token": "%s"},
    "nodes": {"pairing": {"autoApproveCidrs": ["10.0.0.0/8"]}},
  },
  "plugins": {"allow": ["voice-live", "webhooks"]},
}
""" % (SENDER_IDS + (GATEWAY_TOKEN,))

CONFIG_EXPECTED_RULES = [
    "tools.exec.security = full",
    "tools.exec.ask = off",
    "tools.elevated.enabled = true (<3 sender(s)>)",
    "tools.allow: exec",
    "tools.allow: browser",   # non-string 42 skipped
    "tools.fs.workspaceOnly = false",
    "channel discord.dmPolicy = open",
    "gateway.auth.mode = none",
    "gateway.nodes.autoApproveCidr: 10.0.0.0/8",
    "plugins.allow: voice-live",
    "plugins.allow: webhooks",
]

APPROVALS = {
    "version": 1,
    "defaults": {"security": "full", "ask": "off", "autoAllowSkills": True},
    "agents": {
        "main": {
            "allowlist": [
                {"pattern": "bash", "addedAt": 1751000000},
                {"pattern": "rg"},
                {"pattern": "/opt/homebrew/bin/jq", "argPattern": "-r .name"},
            ],
            "denylist": [{"pattern": "rm"}],
        },
        "family": {"allowlist": [{"pattern": "uname"}]},
    },
    "socket": {"token": SOCKET_TOKEN},
}

APPROVAL_RULES = [
    "exec-approval [main]: bash",
    "exec-approval [main]: rg",
    "exec-approval [main]: /opt/homebrew/bin/jq (args ~ -r .name)",
    "exec-approval [family]: uname",
]

DEFAULTS_RULES = [
    "exec-approvals.defaults.security = full",
    "exec-approvals.defaults.ask = off",
    "exec-approvals.defaults.autoAllowSkills = true",
]


def _by_label(docs):
    return {d.info.label: d for d in docs}


class OpenClawEnvCase(unittest.TestCase):
    """Tempdir HOME with OPENCLAW_CONFIG_PATH / OPENCLAW_STATE_DIR pinned.

    The config path and the state dir deliberately differ, so each env var
    is proven to be honored independently.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.conf_dir = os.path.join(self.dir, "conf")
        self.state_dir = os.path.join(self.dir, "state")
        os.makedirs(self.conf_dir)
        os.makedirs(self.state_dir)
        self.config_path = os.path.join(self.conf_dir, "openclaw.json")
        self.approvals_path = os.path.join(self.state_dir,
                                           "exec-approvals.json")
        env = mock.patch.dict(os.environ, {
            "HOME": self.dir, "USERPROFILE": self.dir,
            "OPENCLAW_CONFIG_PATH": self.config_path,
            "OPENCLAW_STATE_DIR": self.state_dir})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write_config(self, text=CONFIG_TEXT):
        with open(self.config_path, "w") as f:
            f.write(text)

    def _write_approvals(self, data=None, text=None):
        with open(self.approvals_path, "w") as f:
            if text is not None:
                f.write(text)
            else:
                json.dump(APPROVALS if data is None else data, f)

    def _reload_approvals(self):
        with open(self.approvals_path) as f:
            return json.load(f)


class TestDiscovery(OpenClawEnvCase):
    def test_absent_everything_discovers_nothing(self):
        self.assertEqual(openclaw.discover_user_sources(), ())

    def test_config_only_discovers_read_only_document(self):
        self._write_config()
        docs = openclaw.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertIsInstance(docs[0], _base.ReadOnlyRulesDocument)
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(self.config_path))
        self.assertIs(docs[0].info.scope, PermissionScope.USER)
        self.assertIs(docs[0].info.discovered_by,
                      DiscoveryMethod.PRECEDENCE_CHAIN)
        self.assertEqual(docs[0].info.label,
                         "OpenClaw (openclaw.json · read-only)")
        self.assertFalse(docs[0].info.editable)

    def test_approvals_only_discovers_editable_and_defaults_documents(self):
        self._write_approvals()
        docs = openclaw.discover_user_sources()
        self.assertEqual([d.info.label for d in docs],
                         ["OpenClaw · exec approvals",
                          "OpenClaw · exec-approval defaults (read-only)"])
        self.assertIsInstance(docs[0], _base.MappedJsonGrantDocument)
        self.assertIsInstance(docs[1], _base.ReadOnlyRulesDocument)
        self.assertEqual([d.info.editable for d in docs], [True, False])
        for d in docs:
            self.assertIs(d.info.scope, PermissionScope.USER)
            self.assertIs(d.info.discovered_by,
                          DiscoveryMethod.PRECEDENCE_CHAIN)
            self.assertEqual(os.path.realpath(d.info.path),
                             os.path.realpath(self.approvals_path))

    def test_all_surfaces_discovered_config_first(self):
        self._write_config()
        self._write_approvals()
        docs = openclaw.discover_user_sources()
        self.assertEqual([d.info.label for d in docs],
                         ["OpenClaw (openclaw.json · read-only)",
                          "OpenClaw · exec approvals",
                          "OpenClaw · exec-approval defaults (read-only)"])
        self.assertEqual([d.info.editable for d in docs],
                         [False, True, False])


class TestLegacyFallback(unittest.TestCase):
    """~/.clawdbot fallback with the OPENCLAW_* env overrides unset."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        env = mock.patch.dict(os.environ,
                              {"HOME": self.dir, "USERPROFILE": self.dir})
        env.start()
        self.addCleanup(env.stop)   # patch.dict also restores popped keys
        os.environ.pop("OPENCLAW_CONFIG_PATH", None)
        os.environ.pop("OPENCLAW_STATE_DIR", None)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, dirname, name, text):
        base = os.path.join(self.dir, dirname)
        os.makedirs(base, exist_ok=True)
        path = os.path.join(base, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_legacy_clawdbot_config_discovered(self):
        legacy = self._write(".clawdbot", "openclaw.json", CONFIG_TEXT)
        docs = openclaw.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(legacy))
        self.assertEqual(docs[0].info.label,
                         "OpenClaw (openclaw.json · read-only)")
        res = docs[0].read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], CONFIG_EXPECTED_RULES)

    def test_primary_openclaw_dir_preferred_over_legacy(self):
        self._write(".clawdbot", "openclaw.json", CONFIG_TEXT)
        primary = self._write(".openclaw", "openclaw.json",
                              '{"gateway": {"auth": {"mode": "none"}}}')
        docs = openclaw.discover_user_sources()
        self.assertEqual(len(docs), 1)
        self.assertEqual(os.path.realpath(docs[0].info.path),
                         os.path.realpath(primary))
        self.assertEqual([r.text for r in docs[0].read_rules().rules],
                         ["gateway.auth.mode = none"])

    def test_default_home_state_dir_serves_approvals(self):
        self._write(".openclaw", "openclaw.json", CONFIG_TEXT)
        self._write(".openclaw", "exec-approvals.json", json.dumps(APPROVALS))
        docs = openclaw.discover_user_sources()
        self.assertEqual([d.info.label for d in docs],
                         ["OpenClaw (openclaw.json · read-only)",
                          "OpenClaw · exec approvals",
                          "OpenClaw · exec-approval defaults (read-only)"])


class TestConfigRules(OpenClawEnvCase):
    def _doc(self, text=CONFIG_TEXT):
        self._write_config(text)
        docs = openclaw.discover_user_sources()
        self.assertEqual(len(docs), 1)
        return docs[0]

    def test_rules_parse_through_comments_and_trailing_commas(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], CONFIG_EXPECTED_RULES)

    def test_elevated_senders_surface_as_count_only(self):
        res = self._doc().read_rules()
        elevated = [r.text for r in res.rules
                    if r.text.startswith("tools.elevated")]
        self.assertEqual(elevated,
                         ["tools.elevated.enabled = true (<3 sender(s)>)"])
        for rule in res.rules:
            for sender in SENDER_IDS:
                self.assertNotIn(sender, rule.text)

    def test_secrets_never_in_rule_text_across_all_documents(self):
        self._write_config()
        self._write_approvals()
        for doc in openclaw.discover_user_sources():
            res = doc.read_rules()
            self.assertIs(res.status, RuleReadStatus.OK, doc.info.label)
            for rule in res.rules:
                self.assertNotIn(GATEWAY_TOKEN, rule.text)
                self.assertNotIn(SOCKET_TOKEN, rule.text)
                for sender in SENDER_IDS:
                    self.assertNotIn(sender, rule.text)

    def test_dangerous_config_rules_classified(self):
        res = self._doc().read_rules()
        cats = {r.text: apply_detectors(r.text).category for r in res.rules}
        self.assertIs(cats["tools.exec.security = full"],
                      RiskCategory.AUTONOMY)
        self.assertIs(cats["tools.elevated.enabled = true (<3 sender(s)>)"],
                      RiskCategory.AUTONOMY)
        self.assertIs(cats["channel discord.dmPolicy = open"],
                      RiskCategory.AUTONOMY)
        self.assertIs(cats["gateway.auth.mode = none"],
                      RiskCategory.AUTONOMY)
        self.assertIs(cats["tools.exec.ask = off"], RiskCategory.OVERBROAD)
        self.assertIs(cats["tools.fs.workspaceOnly = false"],
                      RiskCategory.OVERBROAD)
        self.assertIs(cats["gateway.nodes.autoApproveCidr: 10.0.0.0/8"],
                      RiskCategory.OVERBROAD)
        self.assertIs(cats["tools.allow: exec"], RiskCategory.OVERBROAD)
        self.assertIs(cats["tools.allow: browser"], RiskCategory.SAFE)
        self.assertIs(cats["plugins.allow: voice-live"], RiskCategory.SAFE)

    def test_protective_and_unknown_shapes_not_surfaced(self):
        res = self._doc(text=json.dumps({
            "tools": {"exec": "full", "elevated": True,
                      "fs": {"workspaceOnly": True}},
            "channels": ["discord"],
            "gateway": {"auth": "none"},
            "plugins": {},
        })).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_empty_file_reads_ok_with_no_rules(self):
        res = self._doc(text="").read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_corrupt_config_is_error(self):
        res = self._doc(text="{ not json").read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_is_read_only_and_file_untouched(self):
        doc = self._doc()
        with open(self.config_path, "rb") as f:
            before = f.read()
        res = doc.remove_rules(
            [PermissionRule("tools.exec.security = full")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        with open(self.config_path, "rb") as f:
            self.assertEqual(f.read(), before)


class TestApprovalsAllowlist(OpenClawEnvCase):
    def setUp(self):
        super().setUp()
        self._write_approvals()

    def _doc(self):
        return _by_label(openclaw.discover_user_sources())[
            "OpenClaw · exec approvals"]

    def test_read_rules_orders_agent_entries(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], APPROVAL_RULES)

    def test_classification_bash_overbroad_rg_safe(self):
        self.assertIs(apply_detectors("exec-approval [main]: bash").category,
                      RiskCategory.OVERBROAD)
        self.assertIs(apply_detectors("exec-approval [main]: rg").category,
                      RiskCategory.SAFE)

    def test_remove_bash_preserves_siblings_and_protective_denylist(self):
        res = self._doc().remove_rules(
            [PermissionRule("exec-approval [main]: bash")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 3)
        data = self._reload_approvals()
        self.assertEqual(data["agents"]["main"]["allowlist"], [
            {"pattern": "rg"},
            {"pattern": "/opt/homebrew/bin/jq", "argPattern": "-r .name"},
        ])
        # Protective denylist, sibling agent, and unrelated keys survive.
        self.assertEqual(data["agents"]["main"]["denylist"],
                         [{"pattern": "rm"}])
        self.assertEqual(data["agents"]["family"], APPROVALS["agents"]["family"])
        self.assertEqual(data["defaults"], APPROVALS["defaults"])
        self.assertEqual(data["version"], 1)
        self.assertEqual(data["socket"], {"token": SOCKET_TOKEN})

    def test_remove_multiple_across_agents(self):
        res = self._doc().remove_rules([
            PermissionRule("exec-approval [main]: rg"),
            PermissionRule("exec-approval [family]: uname"),
        ])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 2)
        self.assertEqual(res.remaining, 2)
        data = self._reload_approvals()
        self.assertEqual([e["pattern"] for e in
                          data["agents"]["main"]["allowlist"]],
                         ["bash", "/opt/homebrew/bin/jq"])
        self.assertEqual(data["agents"]["family"]["allowlist"], [])

    def test_remove_nonmatching_is_no_changes(self):
        res = self._doc().remove_rules(
            [PermissionRule("exec-approval [main]: nope")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 4)
        self.assertEqual(self._reload_approvals(), APPROVALS)

    def test_remove_refuses_symlink(self):
        link_dir = os.path.join(self.dir, "linkstate")
        os.makedirs(link_dir)
        try:
            os.symlink(self.approvals_path,
                       os.path.join(link_dir, "exec-approvals.json"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        with mock.patch.dict(os.environ, {"OPENCLAW_STATE_DIR": link_dir}):
            docs = _by_label(openclaw.discover_user_sources())
        res = docs["OpenClaw · exec approvals"].remove_rules(
            [PermissionRule("exec-approval [main]: bash")])
        self.assertIsNot(res.status, RemovalStatus.APPLIED)
        self.assertEqual(self._reload_approvals(), APPROVALS)  # untouched

    def test_empty_file_reads_ok_for_both_documents(self):
        docs = openclaw.discover_user_sources()   # discover while well-formed
        self._write_approvals(text="")
        for doc in docs:
            res = doc.read_rules()
            self.assertIs(res.status, RuleReadStatus.OK, doc.info.label)
            self.assertEqual(res.rules, ())

    def test_corrupt_json_is_error_for_both_documents(self):
        docs = openclaw.discover_user_sources()
        self._write_approvals(text="{ not json")
        for doc in docs:
            res = doc.read_rules()
            self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO,
                          doc.info.label)
            self.assertEqual(res.rules, ())


class TestApprovalsDefaults(OpenClawEnvCase):
    def setUp(self):
        super().setUp()
        self._write_approvals()

    def _doc(self):
        return _by_label(openclaw.discover_user_sources())[
            "OpenClaw · exec-approval defaults (read-only)"]

    def test_defaults_rules_surfaced_and_classified(self):
        res = self._doc().read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], DEFAULTS_RULES)
        self.assertIs(
            apply_detectors("exec-approvals.defaults.security = full").category,
            RiskCategory.AUTONOMY)
        self.assertIs(
            apply_detectors("exec-approvals.defaults.ask = off").category,
            RiskCategory.OVERBROAD)

    def test_removal_is_read_only_and_writes_nothing(self):
        res = self._doc().remove_rules(
            [PermissionRule("exec-approvals.defaults.security = full")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        self.assertEqual(self._reload_approvals(), APPROVALS)


if __name__ == "__main__":
    unittest.main()
