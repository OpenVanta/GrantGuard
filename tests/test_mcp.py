"""Tests for MCP server definitions as standing grants."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core import audit, mcp, sources, tolerance  # noqa: E402
from grantguard.core.detectors import apply_detectors  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope, RiskCategory,
    RuleReadStatus,
)


def C(text):
    return apply_detectors(text).category


def write(directory, name, obj):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle)
    return path


class TestServerFlattening(unittest.TestCase):
    def test_stdio_server_reports_command_and_args(self):
        rules = mcp.server_rules("files", {
            "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]})
        self.assertEqual(
            rules, ["mcp server files: npx -y @modelcontextprotocol/server-filesystem"])

    def test_remote_server_reports_url(self):
        rules = mcp.server_rules("api", {"type": "sse", "url": "https://x.example/mcp"})
        self.assertEqual(rules, ["mcp server api: https://x.example/mcp"])

    def test_env_and_headers_each_become_a_rule(self):
        rules = mcp.server_rules("s", {
            "command": "run",
            "env": {"A": "1", "B": "2"},
            "headers": {"Authorization": "Bearer xyz"}})
        self.assertIn("mcp s env: A=1", rules)
        self.assertIn("mcp s env: B=2", rules)
        self.assertIn("mcp s header: Authorization: Bearer xyz", rules)

    def test_scope_label_distinguishes_same_name_in_two_places(self):
        rules = mcp.server_rules("s", {"command": "run"}, scope="/repo/a")
        self.assertEqual(rules, ["mcp server s @/repo/a: run"])

    def test_server_with_neither_command_nor_url_is_still_inventoried(self):
        self.assertEqual(mcp.server_rules("ghost", {}),
                         ["mcp server ghost: <no command or url>"])

    def test_malformed_definitions_degrade_quietly(self):
        for name, definition in (("s", None), ("s", "nope"), ("", {}), (None, {}),
                                 ("s", {"env": "nope"}), ("s", {"headers": ["nope"]}),
                                 ("s", {"args": "nope"})):
            rules = mcp.server_rules(name, definition)
            self.assertNotIn(None, rules)
        self.assertEqual(mcp.servers_rules("nope"), [])
        self.assertEqual(mcp.servers_rules(None), [])

    def test_project_file_with_the_wrong_shape_yields_nothing(self):
        """A .mcp.json arrives from a checkout, so its shape is not guaranteed."""
        self.assertEqual(mcp.project_file_rules("nope"), [])
        self.assertEqual(mcp.project_file_rules(None), [])
        self.assertEqual(mcp.project_file_rules({}), [])

    def test_trust_lists_are_surfaced(self):
        self.assertEqual(mcp.trust_rules(["a", "b"], "enabled"),
                         ["mcp trust: a = enabled", "mcp trust: b = enabled"])
        self.assertEqual(mcp.trust_rules("nope", "enabled"), [])


class TestClaudeStateFlattening(unittest.TestCase):
    def test_top_level_and_per_project_servers_are_both_found(self):
        rules = mcp.claude_state_rules({
            "mcpServers": {"top": {"command": "a"}},
            "projects": {"/repo": {"mcpServers": {"scoped": {"command": "b"}}}}})
        self.assertIn("mcp server top: a", rules)
        self.assertIn("mcp server scoped @/repo: b", rules)

    def test_standing_trust_lists_are_found_at_both_levels(self):
        rules = mcp.claude_state_rules({
            "enabledMcpjsonServers": ["x"],
            "projects": {"/repo": {"enabledMcpjsonServers": ["y"],
                                   "disabledMcpjsonServers": ["z"]}}})
        self.assertIn("mcp trust: x = enabled", rules)
        self.assertIn("mcp trust: y = enabled", rules)
        self.assertIn("mcp trust: z = disabled", rules)

    def test_malformed_state_yields_nothing(self):
        for data in ({"projects": "nope"}, {"mcpServers": "nope"}, "nope", None):
            self.assertEqual(mcp.claude_state_rules(data), [])


class TestCredentialDetectionInDefinitions(unittest.TestCase):
    """Secrets are caught wherever they actually live in these definitions."""

    def test_credential_in_env(self):
        detection = apply_detectors("mcp w env: API_KEY=sk-abcdefghij1234567890")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("sk-abcdefghij1234567890", detection.masked_text)

    def test_credential_in_header(self):
        detection = apply_detectors(
            "mcp g header: Authorization: Bearer ghp_abcdefghij1234567890abcd")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("ghp_abcdefghij1234567890abcd", detection.masked_text)

    def test_credential_in_args(self):
        detection = apply_detectors(
            "mcp s server s: npx -y @s/server --api-key sk-abcdefghij1234567890")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("sk-abcdefghij1234567890", detection.masked_text)

    def test_credential_in_url_query_string(self):
        detection = apply_detectors(
            "mcp x server x: https://api.example.com/v1?api_key=abcdef123456789")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("abcdef123456789", detection.masked_text)

    def test_credential_in_url_userinfo(self):
        detection = apply_detectors(
            "mcp x server x: https://user:hunter2secret@api.example.com/v1")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("hunter2secret", detection.masked_text)
        self.assertIn("user:", detection.masked_text)   # the identity stays legible

    def test_credential_in_a_named_request_header(self):
        """A header name is the cue when no scheme word like Bearer is present."""
        detection = apply_detectors("mcp g header: X-Api-Key: AbCd1234EfGh5678ijkl")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("AbCd1234EfGh5678ijkl", detection.masked_text)

    def test_credential_in_an_inline_header_argument(self):
        """Hook and server commands carry headers inline as -H arguments."""
        detection = apply_detectors(
            "hook PreToolUse[*]: curl -H 'X-Key: AbCd1234EfGh5678' https://x.example")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn("AbCd1234EfGh5678", detection.masked_text)

    def test_url_credentials_beyond_the_obvious_parameter_names(self):
        for parameter in ("sig", "signature", "session", "auth", "credential", "pat"):
            text = f"mcp x server x: https://h/mcp?{parameter}=AbCdEf123456789"
            detection = apply_detectors(text)
            self.assertIs(detection.category, RiskCategory.SECRET, parameter)
            self.assertNotIn("AbCdEf123456789", detection.masked_text, parameter)

    def test_an_ordinary_header_is_not_a_credential(self):
        self.assertIs(C("mcp g header: Content-Type: application/json"),
                      RiskCategory.SAFE)

    def test_jwt_is_recognized_without_a_vendor_prefix(self):
        token = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
                 ".dozjgNryP4J3jVmNHl0w5N")
        detection = apply_detectors(f"mcp j env: TOKEN={token}")
        self.assertIs(detection.category, RiskCategory.SECRET)
        self.assertNotIn(token, detection.masked_text)


class TestNoFalsePositiveOnIndirection(unittest.TestCase):
    """Referencing a variable is the correct way to configure these servers.

    Detection keys on the shape of the value, never on the name of the key
    holding it, so the normal configurations below stay quiet.
    """

    def test_variable_references_and_empty_values_are_not_findings(self):
        for rule in ("mcp w env: API_KEY=${WEATHER_KEY}",
                     "mcp w env: API_KEY=$WEATHER_KEY",
                     "mcp w env: API_KEY=",
                     "mcp w env: SECRET_TOKEN=${env:TOKEN}",
                     "mcp x server x: https://api.example.com/v1?api_key=${MY_KEY}",
                     "mcp x server x: https://user:${PW}@api.example.com/v1"):
            self.assertIs(C(rule), RiskCategory.SAFE, rule)

    def test_ordinary_definitions_are_not_findings(self):
        for rule in ("mcp fs server fs: npx -y @modelcontextprotocol/server-filesystem /srv",
                     "mcp fs env: ALLOWED_DIR=/srv/data",
                     "mcp api server api: https://api.example.com/mcp",
                     "mcp trust: repowise = enabled"):
            self.assertIs(C(rule), RiskCategory.SAFE, rule)

    def test_oauth_server_with_nothing_at_rest_is_not_a_finding(self):
        """No static credential means no credential finding."""
        rules = mcp.server_rules("oauth", {
            "type": "http", "url": "https://api.example.com/mcp",
            "headers": {"Content-Type": "application/json"}})
        for rule in rules:
            self.assertIs(C(rule), RiskCategory.SAFE, rule)


class TestDiscovery(unittest.TestCase):
    def test_project_mcp_file_is_discovered_and_read_only(self):
        directory = tempfile.mkdtemp()
        write(directory, ".mcp.json",
              {"mcpServers": {"s": {"command": "run", "env": {"K": "v"}}}})
        docs = sources.discover_project_mcp(directory)
        self.assertEqual(len(docs), 1)
        doc = docs[0]
        self.assertFalse(doc.info.editable)

        result = doc.read_rules()
        self.assertIs(result.status, RuleReadStatus.OK)
        self.assertIn("mcp server s: run", [r.text for r in result.rules])

        removal = doc.remove_rules(result.rules)
        self.assertEqual(removal.removed, 0)

    def test_absent_project_file_yields_no_document(self):
        self.assertEqual(sources.discover_project_mcp(tempfile.mkdtemp()), ())

    def test_unreadable_project_file_reports_an_error_not_a_clean_read(self):
        """A file that could not be parsed must not look like a file with no servers."""
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, ".mcp.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        result = sources.discover_project_mcp(directory)[0].read_rules()
        self.assertIs(result.status, RuleReadStatus.ERROR_FILE_IO)

    def test_claude_state_document_surfaces_mcp_servers(self):
        directory = tempfile.mkdtemp()
        path = write(directory, ".claude.json", {
            "allowedTools": ["Bash(ls)"],
            "mcpServers": {"s": {"command": "run", "env": {
                "API_KEY": "sk-abcdefghij1234567890"}}}})
        info = PermissionDocumentInfo(
            path=path, scope=PermissionScope.CLAUDE_STATE,
            discovered_by=DiscoveryMethod.CLAUDE_STATE,
            label="state", editable=False)
        report = audit.audit_documents(
            [sources.ClaudeStatePermissionDocument(info)],
            tolerance.DEFAULT_TOLERANCE)
        texts = [a.display_text for a in report.document_audits[0].assessments]
        self.assertIn("Bash(ls)", texts)
        self.assertIn("mcp server s: run", texts)
        secrets = [a for a in report.document_audits[0].assessments
                   if a.category is RiskCategory.SECRET]
        self.assertEqual(len(secrets), 1)
        self.assertNotIn("sk-abcdefghij1234567890", secrets[0].display_text)


if __name__ == "__main__":
    unittest.main()
