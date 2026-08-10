"""Shared helpers for agent permission documents.

Small, dependency-free building blocks the per-agent modules compose:
safe JSON/JSONC reading and two reusable PermissionDocument shapes (a
read-only document over precomputed rules, and an editable document whose
grants live in one JSON string array).
"""
import json
import os
from collections.abc import Callable, Iterable

from ..types import (
    PermissionDocumentInfo, PermissionRule, RemovalResult, RemovalStatus,
    RuleReadResult, RuleReadStatus,
)

# Cap any config file an audit reads; permission configs are small, and this
# keeps a pathological multi-GB file from stalling an audit.
MAX_CONFIG_BYTES = 5 * 1024 * 1024


def str_list(value) -> list:
    """Return the string items of a JSON value that should be a list.

    Config files are user-authored and may hold the wrong type where a list is
    expected. Iterating ``value or []`` on a stray string would yield one junk
    rule per character, and on a non-iterable would raise mid-audit. This
    collapses any non-list (or non-string item) to empty, so a malformed config
    degrades to "no grants surfaced" instead of crashing or emitting garbage.
    """
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def read_text(path: str) -> str:
    """Read a config file with a size cap; raises OSError like open()."""
    if os.path.getsize(path) > MAX_CONFIG_BYTES:
        raise OSError(f"file too large to audit: {path}")
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments plus trailing commas from JSONC text.

    String-aware so ``"url": "https://x"`` survives. The result parses with
    the stdlib ``json`` module for well-formed JSONC input.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    stripped = "".join(out)
    # Trailing commas: ", ]" / ", }" become "]" / "}". Same escape-consuming
    # walk as the comment pass, so a string ending in an escaped backslash
    # (e.g. a Windows path "C:\\dir\\") cannot desynchronize string tracking.
    result: list[str] = []
    i, n = 0, len(stripped)
    in_str = False
    while i < n:
        ch = stripped[i]
        if in_str:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(stripped[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            result.append(ch)
            i += 1
            continue
        if ch in "]}":
            j = len(result) - 1
            while j >= 0 and result[j] in " \t\r\n":
                j -= 1
            if j >= 0 and result[j] == ",":
                del result[j]
        result.append(ch)
        i += 1
    return "".join(result)


def load_json(path: str, jsonc: bool = False) -> dict:
    """Load a JSON (optionally JSONC) object file; {} on any shape mismatch.

    An empty or whitespace-only file reads as {} — several agents create
    their config files empty before first use, and "no content" means
    "no grants", not an audit error.
    """
    text = read_text(path)
    if jsonc:
        text = strip_jsonc(text)
    if not text.strip():
        return {}
    data = json.loads(text)
    return data if isinstance(data, dict) else {}


class ReadOnlyRulesDocument:
    """A read-only permission document over rules computed by a reader callable.

    Used for sources GrantGuard can classify but not safely rewrite (TOML with
    comments, JSONC, SQLite state, mixed state files). Mirrors the
    ~/.claude.json precedent: surfaced for visibility, never modified.
    """

    def __init__(self, info: PermissionDocumentInfo,
                 reader: Callable[[str], Iterable[str]]):
        self.info = info
        self._reader = reader

    def read_rules(self) -> RuleReadResult:
        try:
            texts = list(self._reader(self.info.path))
        except (OSError, ValueError, TypeError) as exc:
            return RuleReadResult(RuleReadStatus.ERROR_FILE_IO, (), str(exc))
        return RuleReadResult(
            RuleReadStatus.OK,
            tuple(PermissionRule(t) for t in texts if isinstance(t, str)))

    def remove_rules(self, rules) -> RemovalResult:
        return RemovalResult(RemovalStatus.READ_ONLY, 0, None, False,
                             "source is read-only")


class JsonListGrantDocument:
    """Editable document whose grants are strings in one JSON array.

    ``keypath`` addresses the array inside the object file (e.g.
    ("permissions", "allow")). Rewrites rebuild the JSON — never string
    surgery — preserving all unrelated keys, matching the Claude settings
    document's semantics. Rule text may be shown with a prefix (e.g.
    "Shell(git)" stays raw; a prefixed form is produced by ``render`` and
    stripped by ``unrender`` on removal).
    """

    def __init__(self, info: PermissionDocumentInfo, keypath: tuple[str, ...],
                 render: Callable[[str], str] | None = None,
                 unrender: Callable[[str], str] | None = None):
        self.info = info
        self._keypath = keypath
        self._render = render or (lambda s: s)
        self._unrender = unrender or (lambda s: s)

    def _array(self, data: dict) -> list:
        node = data
        for key in self._keypath[:-1]:
            node = node.get(key, {}) if isinstance(node, dict) else {}
        if not isinstance(node, dict):
            return []
        arr = node.get(self._keypath[-1], [])
        return arr if isinstance(arr, list) else []

    def read_rules(self) -> RuleReadResult:
        try:
            data = load_json(self.info.path)
        except (OSError, ValueError, TypeError) as exc:
            return RuleReadResult(RuleReadStatus.ERROR_FILE_IO, (), str(exc))
        rules = tuple(PermissionRule(self._render(r))
                      for r in self._array(data) if isinstance(r, str))
        return RuleReadResult(RuleReadStatus.OK, rules)

    def remove_rules(self, rules) -> RemovalResult:
        if not self.info.editable:
            return RemovalResult(RemovalStatus.READ_ONLY, 0, None, False,
                                 "source is read-only")
        if os.path.islink(self.info.path):   # CWE-59: never write via symlink
            return RemovalResult(RemovalStatus.ERROR_FILE_IO, 0, None, False,
                                 "refusing to write through a symlink")
        remove = {self._unrender(r.text) for r in rules}
        try:
            data = load_json(self.info.path)
            arr = self._array(data)
            removed = [r for r in arr if isinstance(r, str) and r in remove]
            kept = [r for r in arr if not (isinstance(r, str) and r in remove)]
            if not removed:
                return RemovalResult(RemovalStatus.NO_CHANGES, 0, len(arr), False)
            node = data
            for key in self._keypath[:-1]:
                node = node.setdefault(key, {})
            node[self._keypath[-1]] = kept
            with open(self.info.path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
        except (OSError, ValueError, TypeError) as exc:
            return RemovalResult(RemovalStatus.ERROR_FILE_IO, 0, None, False,
                                 str(exc))
        from .. import detectors
        from ..types import RiskCategory
        had_secret = any(
            detectors.apply_detectors(r).category is RiskCategory.SECRET
            for r in removed)
        return RemovalResult(RemovalStatus.APPLIED, len(removed), len(kept),
                             had_secret)


class MappedJsonGrantDocument:
    """Editable document whose grants map to individual JSON mutations.

    ``extract`` receives the parsed JSON object and returns an ordered list of
    ``(rule_text, remover)`` pairs, where ``remover(data)`` deletes exactly
    that grant from the object. Removal loads the file fresh, re-extracts (so
    stale rule texts are ignored rather than guessed at), applies the matching
    removers, and rebuilds the JSON — preserving every unrelated key.
    """

    def __init__(self, info: PermissionDocumentInfo,
                 extract: Callable[[dict], list], jsonc: bool = False):
        self.info = info
        self._extract = extract
        self._jsonc = jsonc

    def read_rules(self) -> RuleReadResult:
        try:
            data = load_json(self.info.path, jsonc=self._jsonc)
            pairs = self._extract(data)
        except (OSError, ValueError, TypeError) as exc:
            return RuleReadResult(RuleReadStatus.ERROR_FILE_IO, (), str(exc))
        return RuleReadResult(
            RuleReadStatus.OK,
            tuple(PermissionRule(text) for text, _ in pairs))

    def remove_rules(self, rules) -> RemovalResult:
        if not self.info.editable:
            return RemovalResult(RemovalStatus.READ_ONLY, 0, None, False,
                                 "source is read-only")
        if os.path.islink(self.info.path):   # CWE-59: never write via symlink
            return RemovalResult(RemovalStatus.ERROR_FILE_IO, 0, None, False,
                                 "refusing to write through a symlink")
        remove = {r.text for r in rules}
        try:
            data = load_json(self.info.path, jsonc=self._jsonc)
            pairs = self._extract(data)
            removed = 0
            for text, remover in pairs:
                if text in remove:
                    remover(data)
                    removed += 1
            if not removed:
                return RemovalResult(RemovalStatus.NO_CHANGES, 0, len(pairs),
                                     False)
            with open(self.info.path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
        except (OSError, ValueError, TypeError) as exc:
            return RemovalResult(RemovalStatus.ERROR_FILE_IO, 0, None, False,
                                 str(exc))
        return RemovalResult(RemovalStatus.APPLIED, removed,
                             len(pairs) - removed, False)
