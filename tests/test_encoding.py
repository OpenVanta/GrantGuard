"""Regression tests: console output must not crash on a legacy cp1252 code page.

GrantGuard prints box-drawing characters and emoji. On Windows the default
console encoding is ``cp1252``, which cannot encode them, so before this fix the
first ``print`` in an ``audit`` (or ``ui``) run raised ``UnicodeEncodeError`` and
the tool crashed on its opening banner. See ``grantguard.force_utf8_output``.
"""
import argparse
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from grantguard import cli, force_utf8_output  # noqa: E402

# A character from the banner that has no cp1252 encoding.
NON_CP1252 = "═"


class TestForceUtf8Output(unittest.TestCase):
    def test_reconfigures_cp1252_stream_to_utf8(self):
        stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
        self.assertEqual(stream.encoding, "cp1252")
        force_utf8_output(stream)
        self.assertEqual(stream.encoding, "utf-8")
        # Would raise UnicodeEncodeError under cp1252; must succeed now.
        stream.write(NON_CP1252 * 10)
        stream.flush()

    def test_stream_without_reconfigure_is_ignored(self):
        # io.StringIO (used by tests) has no reconfigure(); must be a no-op.
        force_utf8_output(io.StringIO())


class TestCliAuditOnCp1252Console(unittest.TestCase):
    """End-to-end: an audit whose stdout is a cp1252 console must not crash."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.home = os.path.join(self.dir, "home")
        os.makedirs(os.path.join(self.home, ".claude"), exist_ok=True)
        # Empty allowlist keeps the exit code at 0 (a clean audit); the crash
        # this guards against is on the opening banner, printed before findings.
        with open(os.path.join(self.home, ".claude", "settings.json"), "w",
                  encoding="utf-8") as f:
            json.dump({"permissions": {"allow": []}}, f)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _expand(self, path):
        if path == "~":
            return self.home
        if path.startswith("~/") or path.startswith("~\\"):
            return os.path.join(self.home, path[2:])
        return path

    def test_audit_writes_banner_without_unicode_error(self):
        console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
        args = cli.add_audit_args(argparse.ArgumentParser()).parse_args([])
        old_stdout = sys.stdout
        sys.stdout = console
        try:
            with mock.patch.object(cli.sources.os.path, "expanduser",
                                   side_effect=self._expand), \
                 mock.patch.object(cli.sources, "managed_settings_path",
                                   return_value=os.path.join(self.dir, "none.json")):
                code = cli.run_args(args)  # must not raise UnicodeEncodeError
        finally:
            sys.stdout = old_stdout
        console.flush()
        out = console.buffer.getvalue().decode("utf-8")
        self.assertEqual(code, 0)
        self.assertIn("GRANTGUARD", out)
        self.assertIn(NON_CP1252, out)


if __name__ == "__main__":
    unittest.main()
