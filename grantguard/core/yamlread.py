"""Minimal YAML reading for agent config files.

The standard library has no YAML parser and GrantGuard ships zero
dependencies, so this module reads the narrow block-style subset that
machine-written agent configs (PyYAML ``safe_dump`` output) actually use:
nested mappings by 2-space indentation, ``- item`` sequences, plain or
quoted scalars, booleans, integers, and ``#`` comments.

Like ``tomlread``, it favors safety over completeness: anything outside the
subset (anchors, aliases, multi-line scalars, flow collections, tabs) is
skipped rather than guessed, so an audit never reports a value the file does
not contain. Audited YAML sources are read-only throughout GrantGuard.
"""
from __future__ import annotations

import re

_KEY = re.compile(r"^(?P<key>[A-Za-z0-9_.-]+|\"[^\"]*\"|'[^']*')\s*:\s*(?P<rest>.*)$")


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def _scalar(raw: str):
    raw = raw.strip()
    if not raw:
        return None
    if raw[0] in "\"'":
        return _unquote(raw)
    if raw in ("true", "True", "yes", "on"):
        return True
    if raw in ("false", "False", "no", "off"):
        return False
    if raw in ("null", "~", "None"):
        return None
    if re.fullmatch(r"[+-]?\d{1,18}", raw):
        return int(raw)
    if raw[0] in "&*|>{}[]":     # anchors/aliases/block/flow: out of subset
        return None
    return raw


def _strip_comment(line: str) -> str:
    out = []
    in_s = in_d = False
    for ch in line:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            break
        out.append(ch)
    return "".join(out)


def load_yaml(text: str) -> dict:
    """Parse block-style YAML into a dict; skips out-of-subset constructs."""
    root: dict = {}
    # stack of (indent, container) — container is dict or list
    stack: list[tuple[int, object]] = [(-1, root)]
    pending_key: tuple[int, dict, str] | None = None   # key awaiting nested block

    for raw_line in text.splitlines():
        if "\t" in raw_line[:len(raw_line) - len(raw_line.lstrip())]:
            continue                                    # tab indent: skip line
        line = _strip_comment(raw_line.rstrip())
        if not line.strip() or line.strip() == "---":
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()

        # Resolve where this line belongs.
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            stack = [(-1, root)]
        parent = stack[-1][1]

        if pending_key is not None:
            pk_indent, pk_dict, pk_name = pending_key
            if indent > pk_indent:
                container: object = [] if content.startswith("- ") or content == "-" else {}
                pk_dict[pk_name] = container
                stack.append((pk_indent, container))
                parent = container
            else:
                pk_dict[pk_name] = None
            pending_key = None

        if content.startswith("- ") or content == "-":
            if not isinstance(parent, list):
                continue                                # sequence outside list
            item = content[1:].strip()
            value = _scalar(item)
            if value is not None or item in ("null", "~", ""):
                parent.append(value)
            continue

        match = _KEY.match(content)
        if match is None or not isinstance(parent, dict):
            continue
        key = _unquote(match.group("key"))
        rest = match.group("rest").strip()
        if rest == "":
            pending_key = (indent, parent, key)
            continue
        value = _scalar(rest)
        if value is not None or rest in ("null", "~"):
            parent[key] = value
    if pending_key is not None:
        pending_key[1][pending_key[2]] = None
    return root
