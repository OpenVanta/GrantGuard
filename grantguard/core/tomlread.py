"""Minimal TOML reading for agent config files.

Uses the standard library's ``tomllib`` on Python 3.11+. On 3.10, where
``tomllib`` does not exist, falls back to a deliberately small reader that
covers the subset of TOML that agent permission configs actually use:
top-level and ``[section]`` / ``[section."quoted.key"]`` tables, string,
boolean, integer, and single-line array values, and ``#`` comments.

The fallback favors safety over completeness: anything it cannot confidently
parse is skipped rather than guessed, so a permission audit never reports a
value the file does not contain. Callers treat TOML sources as read-only, so
round-trip fidelity is not required here.
"""
from __future__ import annotations

import re

try:  # Python 3.11+
    import tomllib as _tomllib
except ModuleNotFoundError:  # Python 3.10
    _tomllib = None

# One [table] header: bare or basic-quoted dotted parts. Bounded for safety.
_HEADER = re.compile(r"^\[\s*(?P<name>[^\[\]]{1,300})\s*\]\s*(?:#.*)?$")
_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def _split_dotted(name: str) -> list[str] | None:
    """Split a dotted table name honoring basic-quoted parts; None if invalid."""
    parts: list[str] = []
    i, n = 0, len(name)
    while i < n:
        if name[i].isspace():
            i += 1
            continue
        if name[i] == '"':
            end = name.find('"', i + 1)
            if end < 0:
                return None
            parts.append(name[i + 1:end])
            i = end + 1
        else:
            j = i
            while j < n and name[j] not in ".\"":
                j += 1
            part = name[i:j].strip()
            if not part or not _BARE_KEY.match(part):
                return None
            parts.append(part)
            i = j
        while i < n and name[i].isspace():
            i += 1
        if i < n:
            if name[i] != ".":
                return None
            i += 1
    return parts or None


def _parse_scalar(raw: str):
    """Parse one scalar/array value; return (ok, value)."""
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        body = raw[1:-1]
        if '"' in body or "\\" in body:      # escapes: out of subset
            return False, None
        return True, body
    if raw in ("true", "false"):
        return True, raw == "true"
    if re.fullmatch(r"[+-]?\d{1,18}", raw):
        return True, int(raw)
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return True, []
        items = []
        for piece in _split_array_items(inner):
            ok, val = _parse_scalar(piece)
            if not ok:
                return False, None
            items.append(val)
        return True, items
    return False, None


def _split_array_items(inner: str) -> list[str]:
    """Split a single-line array body on top-level commas (string-aware)."""
    items, buf, in_str = [], [], False
    for ch in inner:
        if ch == '"':
            in_str = not in_str
            buf.append(ch)
        elif ch == "," and not in_str:
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append("".join(buf))
    return [i.strip() for i in items if i.strip()]


def _strip_comment(line: str) -> str:
    """Remove a trailing # comment outside of strings."""
    out, in_str = [], False
    for ch in line:
        if ch == '"':
            in_str = not in_str
        elif ch == "#" and not in_str:
            break
        out.append(ch)
    return "".join(out)


def _fallback_loads(text: str) -> dict:
    root: dict = {}
    table = root
    for raw_line in text.splitlines():
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("["):
            header = None if line.startswith("[[") else _HEADER.match(line)
            if header is None:          # arrays-of-tables / malformed header:
                table = None            # ignore keys until the next good header
                continue
            parts = _split_dotted(header.group("name"))
            if parts is None:
                table = None
                continue
            table = root
            for part in parts:
                nxt = table.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    table[part] = nxt
                table = nxt
            continue
        if table is None or "=" not in line:
            continue
        key, _, raw_val = line.partition("=")
        key = key.strip()
        if key.startswith('"') and key.endswith('"') and len(key) >= 2:
            key = key[1:-1]
        elif not _BARE_KEY.match(key):
            continue
        ok, value = _parse_scalar(raw_val)
        if ok:
            table[key] = value
    return root


def load_toml(text: str) -> dict:
    """Parse TOML text into a dict; empty dict when unparseable.

    Callers audit configs, so a parse failure must degrade to "no grants
    surfaced", never an exception mid-audit.
    """
    if _tomllib is not None:
        try:
            return _tomllib.loads(text)
        except (_tomllib.TOMLDecodeError, ValueError):
            return {}
    return _fallback_loads(text)
