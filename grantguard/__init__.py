"""GrantGuard — Claude Code permission allowlist auditor."""
import sys

__version__ = "0.1.0"


def force_utf8_output(*streams):
    """Best-effort switch of console text streams to UTF-8.

    GrantGuard's output uses box-drawing characters (``═``, ``─``) and emoji.
    On a legacy code page — notably Windows ``cp1252`` — the default
    ``sys.stdout`` cannot encode them, so the very first ``print`` raises
    ``UnicodeEncodeError`` and the tool crashes before showing anything.
    Reconfiguring the stream to UTF-8 fixes that.

    Called with no arguments it targets ``sys.stdout`` and ``sys.stderr``.
    Streams that can't be reconfigured (e.g. an ``io.StringIO`` used in tests,
    or a stream already producing UTF-8) are left untouched.
    """
    for stream in streams or (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass
