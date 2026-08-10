"""OpenCode (opencode.ai / sst) standing permissions.

OpenCode's ``permission`` config is allow/ask/deny per tool, optionally as a
glob-pattern map per tool (``"bash": {"git *": "allow"}``), plus per-agent
overrides under ``agent.<name>.permission``. Only ``allow`` entries are
standing grants; ``ask``/``deny`` are protective. Note OpenCode's own
defaults are permissive — most tools default to allow when unconfigured —
so an EMPTY config is not evidence of a tight setup; GrantGuard audits what
was explicitly granted.

Sources audited:

- ``~/.config/opencode/opencode.json`` (user) and ``<project>/opencode.json``
  / ``<project>/.opencode/opencode.json`` (project) — editable (strict JSON,
  rebuild preserves unrelated keys).
- The same paths with ``.jsonc`` — read-only (a stdlib rewrite would destroy
  comments).
- macOS managed config ``/Library/Application Support/opencode/opencode.json``
  — read-only enterprise policy layer.
"""
import os
import platform

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "OpenCode"


def _permission_pairs(container, prefix, base_remover_path):
    """Flatten one permission block into (rule_text, remover) pairs."""
    pairs = []
    permission = container.get("permission")
    if isinstance(permission, str):
        if permission == "allow":
            def remove_blanket(d, path=base_remover_path):
                node = _walk(d, path)
                if isinstance(node, dict):
                    node.pop("permission", None)
            pairs.append((f"{prefix}permission = allow", remove_blanket))
        return pairs
    if not isinstance(permission, dict):
        return pairs
    for tool, value in permission.items():
        if not isinstance(tool, str):
            continue
        if isinstance(value, str):
            if value == "allow":
                def remove_tool(d, path=base_remover_path, t=tool):
                    node = _walk(d, path)
                    perm = node.get("permission") if isinstance(node, dict) else None
                    if isinstance(perm, dict):
                        perm.pop(t, None)
                pairs.append((f"{prefix}permission.{tool} = allow", remove_tool))
        elif isinstance(value, dict):
            for pattern, action in value.items():
                if isinstance(pattern, str) and action == "allow":
                    def remove_pattern(d, path=base_remover_path, t=tool,
                                       p=pattern):
                        node = _walk(d, path)
                        perm = node.get("permission") if isinstance(node, dict) else None
                        tool_map = perm.get(t) if isinstance(perm, dict) else None
                        if isinstance(tool_map, dict):
                            tool_map.pop(p, None)
                    pairs.append(
                        (f"{prefix}permission.{tool}: {pattern} = allow",
                         remove_pattern))
    return pairs


def _walk(data, path):
    node = data
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _extract(data):
    pairs = _permission_pairs(data, "", ())
    agents = data.get("agent")
    if isinstance(agents, dict):
        for name, agent_cfg in agents.items():
            if isinstance(name, str) and isinstance(agent_cfg, dict):
                pairs.extend(_permission_pairs(
                    agent_cfg, f"agent.{name}.", ("agent", name)))
    return pairs


def _reader_for(path):
    """Read-only rule reader for JSONC / managed variants."""
    def read(p):
        data = _base.load_json(p, jsonc=True)
        return [text for text, _ in _extract(data)]
    return read


def _documents_for(base_path, scope, label):
    """Yield documents for opencode.json[c] at one location."""
    docs = []
    strict = base_path + ".json"
    if os.path.exists(strict):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=strict, scope=scope,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label=label, editable=True), _extract))
    jsonc = base_path + ".jsonc"
    if os.path.exists(jsonc):
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=jsonc, scope=scope,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label=f"{label} (jsonc · read-only)", editable=False),
            _reader_for(jsonc)))
    return docs


def discover_user_sources():
    docs = []
    if platform.system() == "Darwin":
        managed = "/Library/Application Support/opencode/opencode"
    elif platform.system() == "Windows":
        managed = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                               "opencode", "opencode")
    else:
        managed = "/etc/opencode/opencode"
    for suffix in (".json", ".jsonc"):
        managed_path = managed + suffix
        if os.path.exists(managed_path):
            docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
                path=managed_path, scope=PermissionScope.ENTERPRISE,
                discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
                label="OpenCode (managed · read-only)", editable=False),
                _reader_for(managed_path)))
    user_base = os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
            os.path.join("~", ".config")), "opencode", "opencode")
    docs += _documents_for(user_base, PermissionScope.USER, "OpenCode")
    return tuple(docs)


def discover_project_sources(root):
    docs = []
    docs += _documents_for(os.path.join(root, "opencode"),
                           PermissionScope.PROJECT, "OpenCode (project)")
    docs += _documents_for(os.path.join(root, ".opencode", "opencode"),
                           PermissionScope.PROJECT, "OpenCode (project)")
    return tuple(docs)
