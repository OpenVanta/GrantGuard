"""Tests for shared agent-document helpers in grantguard.core.agents._base."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard.core.agents import _base  # noqa: E402
from grantguard.core.types import (  # noqa: E402
    DiscoveryMethod, PermissionDocumentInfo, PermissionRule, PermissionScope,
    RemovalStatus, RuleReadStatus,
)


def _info(path, editable=True, label="Test"):
    return PermissionDocumentInfo(
        path=path, scope=PermissionScope.UNKNOWN,
        discovered_by=DiscoveryMethod.EXPLICIT_INPUT, label=label,
        editable=editable)


class TestStripJsonc(unittest.TestCase):
    def test_line_comments_removed(self):
        text = '{\n// top comment\n"a": 1 // trailing\n}\n'
        self.assertEqual(json.loads(_base.strip_jsonc(text)), {"a": 1})

    def test_block_comments_removed(self):
        text = '{"a": /* inline */ 1, /* multi\nline */ "b": 2}'
        self.assertEqual(json.loads(_base.strip_jsonc(text)), {"a": 1, "b": 2})

    def test_comment_markers_inside_strings_survive(self):
        text = ('{"url": "https://example.com/x",\n'
                ' "glob": "src/**/*.js",\n'
                ' "note": "a//b /*c*/"}')
        data = json.loads(_base.strip_jsonc(text))
        self.assertEqual(data["url"], "https://example.com/x")
        self.assertEqual(data["glob"], "src/**/*.js")
        self.assertEqual(data["note"], "a//b /*c*/")

    def test_escaped_quote_in_string_survives(self):
        text = '{"a": "say \\" // still in string", "b": 1}'
        data = json.loads(_base.strip_jsonc(text))
        self.assertEqual(data["a"], 'say " // still in string')
        self.assertEqual(data["b"], 1)

    def test_trailing_commas_removed(self):
        text = '{"allow": ["git status", "ls -la",], "deep": {"x": 1,},}'
        data = json.loads(_base.strip_jsonc(text))
        self.assertEqual(data["allow"], ["git status", "ls -la"])
        self.assertEqual(data["deep"], {"x": 1})

    def test_comma_inside_string_before_bracket_kept(self):
        text = '{"a": ["x,"], "b": "y,"}'
        data = json.loads(_base.strip_jsonc(text))
        self.assertEqual(data["a"], ["x,"])
        self.assertEqual(data["b"], "y,")

    def test_realistic_jsonc_config_parses(self):
        text = ('{\n'
                '  // agent grants\n'
                '  "permissions": {\n'
                '    "allow": [\n'
                '      "git status", /* reviewed */\n'
                '      "npm run build",\n'
                '    ],\n'
                '  },\n'
                '}\n')
        data = json.loads(_base.strip_jsonc(text))
        self.assertEqual(data["permissions"]["allow"],
                         ["git status", "npm run build"])


class TestReadTextAndLoadJson(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_read_text_returns_contents(self):
        with open(self.path, "w") as f:
            f.write('{"a": 1}')
        self.assertEqual(_base.read_text(self.path), '{"a": 1}')

    def test_read_text_over_size_cap_raises_oserror(self):
        with open(self.path, "wb") as f:
            f.truncate(_base.MAX_CONFIG_BYTES + 1)   # sparse, no real I/O
        with self.assertRaisesRegex(OSError, "too large"):
            _base.read_text(self.path)

    def test_read_text_missing_file_raises_oserror(self):
        with self.assertRaises(OSError):
            _base.read_text(os.path.join(self.dir, "nope.json"))

    def test_load_json_empty_file_is_empty_dict(self):
        open(self.path, "w").close()
        self.assertEqual(_base.load_json(self.path), {})

    def test_load_json_whitespace_only_is_empty_dict(self):
        with open(self.path, "w") as f:
            f.write("  \n\t\n")
        self.assertEqual(_base.load_json(self.path), {})

    def test_load_json_non_dict_top_level_is_empty_dict(self):
        with open(self.path, "w") as f:
            json.dump(["git status"], f)
        self.assertEqual(_base.load_json(self.path), {})

    def test_load_json_jsonc_flag_strips_comments(self):
        with open(self.path, "w") as f:
            f.write('{\n// comment\n"allow": ["git status",],\n}\n')
        self.assertEqual(_base.load_json(self.path, jsonc=True),
                         {"allow": ["git status"]})

    def test_load_json_corrupt_file_raises_value_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        with self.assertRaises(ValueError):
            _base.load_json(self.path)


SECRET_RULE = 'export REG_KEY="abcd1234efgh5678ijkl"'


def _list_doc(path, editable=True, keypath=("permissions", "allow"),
              render=None, unrender=None):
    return _base.JsonListGrantDocument(_info(path, editable=editable),
                                       keypath, render=render,
                                       unrender=unrender)


class TestJsonListGrantDocument(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.json")
        self._write({"permissions": {"allow": ["git status", "npm run build",
                                               SECRET_RULE],
                                     "deny": ["rm -rf /"]},
                     "theme": "dark"})

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, data):
        with open(self.path, "w") as f:
            json.dump(data, f)

    def _read(self):
        with open(self.path) as f:
            return json.load(f)

    def test_read_rules_reads_keypath_array(self):
        res = _list_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules],
                         ["git status", "npm run build", SECRET_RULE])

    def test_read_rules_skips_non_string_entries(self):
        self._write({"permissions": {"allow": ["git status", 7, None]}})
        res = _list_doc(self.path).read_rules()
        self.assertEqual([r.text for r in res.rules], ["git status"])

    def test_read_rules_missing_keypath_is_ok_and_empty(self):
        self._write({"theme": "dark"})
        res = _list_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_non_dict_keypath_node_is_ok_and_empty(self):
        self._write({"permissions": "oops"})
        res = _list_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual(res.rules, ())

    def test_read_rules_missing_file_is_error(self):
        res = _list_doc(os.path.join(self.dir, "nope.json")).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_read_rules_corrupt_file_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = _list_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)

    def test_render_prefixes_and_unrender_strips_on_removal(self):
        self._write({"allow": ["git status", "ls -la"]})
        doc = _list_doc(self.path, keypath=("allow",),
                        render=lambda s: f"Shell({s})",
                        unrender=lambda s: s[6:-1])
        res = doc.read_rules()
        self.assertEqual([r.text for r in res.rules],
                         ["Shell(git status)", "Shell(ls -la)"])
        rem = doc.remove_rules([PermissionRule("Shell(git status)")])
        self.assertIs(rem.status, RemovalStatus.APPLIED)
        self.assertEqual(rem.removed, 1)
        self.assertEqual(self._read()["allow"], ["ls -la"])

    def test_remove_applies_matches_and_preserves_unrelated_keys(self):
        res = _list_doc(self.path).remove_rules(
            [PermissionRule("npm run build")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 2)
        self.assertFalse(res.had_secret)
        data = self._read()
        self.assertEqual(data["permissions"]["allow"],
                         ["git status", SECRET_RULE])
        self.assertEqual(data["permissions"]["deny"], ["rm -rf /"])  # sibling
        self.assertEqual(data["theme"], "dark")                      # top level

    def test_remove_flags_secret_rules(self):
        res = _list_doc(self.path).remove_rules([PermissionRule(SECRET_RULE)])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertTrue(res.had_secret)

    def test_remove_nonmatching_is_no_changes(self):
        before = self._read()
        res = _list_doc(self.path).remove_rules([PermissionRule("nope")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 3)
        self.assertEqual(self._read(), before)   # file untouched

    def test_remove_on_readonly_doc_is_read_only_and_writes_nothing(self):
        res = _list_doc(self.path, editable=False).remove_rules(
            [PermissionRule("git status")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)
        self.assertEqual(len(self._read()["permissions"]["allow"]), 3)

    def test_remove_refuses_symlink(self):
        link = os.path.join(self.dir, "link.json")
        try:
            os.symlink(self.path, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        res = _list_doc(link).remove_rules([PermissionRule("git status")])
        self.assertIs(res.status, RemovalStatus.ERROR_FILE_IO)
        self.assertEqual(len(self._read()["permissions"]["allow"]), 3)

    def test_remove_on_corrupt_file_is_error_file_io(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = _list_doc(self.path).remove_rules([PermissionRule("git status")])
        self.assertIs(res.status, RemovalStatus.ERROR_FILE_IO)


def _mcp_extract(data):
    pairs = []
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for name in list(servers):
            def remover(d, name=name):
                d.get("mcpServers", {}).pop(name, None)
            pairs.append((f"mcp:{name}", remover))
    return pairs


def _mapped_doc(path, editable=True, jsonc=False):
    return _base.MappedJsonGrantDocument(_info(path, editable=editable),
                                         _mcp_extract, jsonc=jsonc)


class TestMappedJsonGrantDocument(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.json")
        self._write({"mcpServers": {"jira": {"url": "https://jira.example"},
                                    "web": {"url": "https://web.example"}},
                     "theme": "dark"})

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, data):
        with open(self.path, "w") as f:
            json.dump(data, f)

    def _read(self):
        with open(self.path) as f:
            return json.load(f)

    def test_read_rules_lists_extracted_grants(self):
        res = _mapped_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["mcp:jira", "mcp:web"])

    def test_read_rules_jsonc_file(self):
        with open(self.path, "w") as f:
            f.write('{\n// servers\n"mcpServers": {"jira": {},},\n}\n')
        res = _mapped_doc(self.path, jsonc=True).read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["mcp:jira"])

    def test_read_rules_corrupt_file_is_error(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = _mapped_doc(self.path).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())

    def test_remove_applies_only_exactly_matching_removers(self):
        res = _mapped_doc(self.path).remove_rules(
            [PermissionRule("mcp:jira"), PermissionRule("mcp:ghost")])
        self.assertIs(res.status, RemovalStatus.APPLIED)
        self.assertEqual(res.removed, 1)
        self.assertEqual(res.remaining, 1)
        data = self._read()
        self.assertEqual(list(data["mcpServers"]), ["web"])
        self.assertEqual(data["theme"], "dark")   # unrelated key preserved

    def test_remove_nonmatching_is_no_changes(self):
        before = self._read()
        res = _mapped_doc(self.path).remove_rules([PermissionRule("mcp:ghost")])
        self.assertIs(res.status, RemovalStatus.NO_CHANGES)
        self.assertEqual(res.removed, 0)
        self.assertEqual(res.remaining, 2)
        self.assertEqual(self._read(), before)   # file untouched

    def test_remove_on_readonly_doc_is_read_only_and_writes_nothing(self):
        res = _mapped_doc(self.path, editable=False).remove_rules(
            [PermissionRule("mcp:jira")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(len(self._read()["mcpServers"]), 2)

    def test_remove_refuses_symlink(self):
        link = os.path.join(self.dir, "link.json")
        try:
            os.symlink(self.path, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this platform")
        res = _mapped_doc(link).remove_rules([PermissionRule("mcp:jira")])
        self.assertIs(res.status, RemovalStatus.ERROR_FILE_IO)
        self.assertEqual(len(self._read()["mcpServers"]), 2)

    def test_remove_on_corrupt_file_is_error_file_io(self):
        with open(self.path, "w") as f:
            f.write("{ not json")
        res = _mapped_doc(self.path).remove_rules([PermissionRule("mcp:jira")])
        self.assertIs(res.status, RemovalStatus.ERROR_FILE_IO)


class TestReadOnlyRulesDocument(unittest.TestCase):
    def _doc(self, reader):
        return _base.ReadOnlyRulesDocument(
            _info("/nonexistent/agent.toml", editable=False), reader)

    def test_read_rules_uses_reader_and_filters_non_strings(self):
        doc = self._doc(lambda path: ["git status", 7, "ls -la"])
        res = doc.read_rules()
        self.assertIs(res.status, RuleReadStatus.OK)
        self.assertEqual([r.text for r in res.rules], ["git status", "ls -la"])

    def test_reader_oserror_surfaces_as_error_file_io(self):
        def reader(path):
            raise OSError(f"cannot read {path}")
        res = self._doc(reader).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertEqual(res.rules, ())
        self.assertIn("cannot read", res.message)

    def test_reader_value_error_surfaces_as_error_file_io(self):
        def reader(path):
            raise ValueError("corrupt config")
        res = self._doc(reader).read_rules()
        self.assertIs(res.status, RuleReadStatus.ERROR_FILE_IO)
        self.assertIn("corrupt config", res.message)

    def test_remove_is_read_only(self):
        res = self._doc(lambda path: ["git status"]).remove_rules(
            [PermissionRule("git status")])
        self.assertIs(res.status, RemovalStatus.READ_ONLY)
        self.assertEqual(res.removed, 0)


if __name__ == "__main__":
    unittest.main()


class EscapedBackslashRegression(unittest.TestCase):
    """A string ending in an escaped backslash must not break the
    trailing-comma pass (bug fix: Windows-path values in JSONC)."""

    def test_trailing_comma_after_backslash_string(self):
        import json as jsonlib
        text = '{"a": "C:\\\\dir\\\\", "b": [1, 2,]}'
        parsed = jsonlib.loads(_base.strip_jsonc(text))
        self.assertEqual(parsed["a"], "C:\\dir\\")
        self.assertEqual(parsed["b"], [1, 2])


class StrListGuard(unittest.TestCase):
    """A config key that should be a list but holds the wrong type must
    degrade to no rules, never crash or emit per-character junk (bug-fix
    class sweep across every agent module's list iterations)."""

    def test_str_list_shapes(self):
        self.assertEqual(_base.str_list(["a", "b"]), ["a", "b"])
        self.assertEqual(_base.str_list("bash"), [])       # not per-char
        self.assertEqual(_base.str_list(42), [])           # non-iterable
        self.assertEqual(_base.str_list(None), [])
        self.assertEqual(_base.str_list({"a": 1}), [])
        self.assertEqual(_base.str_list(["ok", 7, {}]), ["ok"])  # drops non-str

    def test_reader_over_malformed_never_crashes(self):
        # A read-only reader that iterates a string-typed grant list must
        # surface zero rules (not garbage, not an exception).
        import json as jsonlib
        import tempfile
        from grantguard.core.agents import openclaw
        from grantguard.core.types import (
            PermissionDocumentInfo, PermissionScope, DiscoveryMethod,
            RuleReadStatus)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "openclaw.json")
            with open(path, "w") as f:
                jsonlib.dump({"tools": {"allow": "exec", "exec": {"security": 5}},
                             "plugins": {"allow": 99}}, f)
            doc = _base.ReadOnlyRulesDocument(PermissionDocumentInfo(
                path, PermissionScope.USER, DiscoveryMethod.PRECEDENCE_CHAIN,
                "x", False), openclaw._config_reader)
            rr = doc.read_rules()
            self.assertIs(rr.status, RuleReadStatus.OK)
            self.assertEqual(rr.rules, ())


class AgentTagging(unittest.TestCase):
    """The discovery aggregator stamps each document with its owning agent,
    and Claude sources keep the default."""

    def test_default_agent_is_claude_code(self):
        from grantguard.core.types import (
            PermissionDocumentInfo, PermissionScope, DiscoveryMethod)
        info = PermissionDocumentInfo(
            "/x", PermissionScope.USER, DiscoveryMethod.PRECEDENCE_CHAIN,
            "x", True)
        self.assertEqual(info.agent, "Claude Code")

    def test_aggregator_tags_agent_name(self):
        import json as jsonlib
        import tempfile
        from unittest import mock
        from grantguard.core.agents import discover_agent_user_sources
        with tempfile.TemporaryDirectory() as tmp:
            copilot_dir = os.path.join(tmp, ".copilot")
            os.makedirs(copilot_dir)
            with open(os.path.join(copilot_dir, "config.json"), "w") as f:
                jsonlib.dump({"trustedFolders": ["/x"]}, f)
            with mock.patch.dict(os.environ,
                                 {"HOME": tmp, "USERPROFILE": tmp}, clear=False):
                os.environ.pop("OPENCLAW_CONFIG_PATH", None)
                os.environ.pop("OPENCLAW_STATE_DIR", None)
                docs = discover_agent_user_sources()
            agents = {d.info.agent for d in docs}
            self.assertIn("GitHub Copilot", agents)
            self.assertNotIn("Claude Code", agents)  # only agent sources here
