"""Cursor (cursor.com) standing permissions — CLI and IDE surfaces.

Sources audited:

- ``~/.cursor/cli-config.json`` — Cursor CLI global config. Grants live in
  ``permissions.allow`` (tool-call patterns like ``Shell(git)``,
  ``Read(src/**)``, ``Mcp(server:tool)``); ``permissions.deny`` is protective
  and therefore NOT flagged. ``approvalMode`` and sandbox/webfetch settings
  are surfaced as policy rules. The allow array is editable (strict JSON,
  rebuild preserves unrelated keys — including credential cache keys, which
  are never read into rule text).
- ``~/.cursor/permissions.json`` — IDE agent standing permissions:
  ``terminalAllowlist``, ``mcpAllowlist``, ``autoRun.allow_instructions``.
  Editable per-array.
- ``<project>/.cursor/cli.json`` and ``<project>/.cursor/permissions.json`` —
  project-scope overlays with the same shapes.

The IDE Settings-UI state inside ``state.vscdb`` (SQLite) is deliberately not
opened: it is live application state owned by a possibly-running IDE.
"""
import json
import os

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "Cursor"


def _doc(path, scope, label, keypath, prefix=None):
    editable = True
    info = PermissionDocumentInfo(
        path=path, scope=scope, discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
        label=label, editable=editable)
    if prefix:
        return _base.JsonListGrantDocument(
            info, keypath,
            render=lambda s, p=prefix: f"{p}{s}",
            unrender=lambda s, p=prefix: s[len(p):] if s.startswith(p) else s)
    return _base.JsonListGrantDocument(info, keypath)


def _policy_reader(path):
    """Surface CLI policy settings (non-array grants) as read-only rules."""
    data = _base.load_json(path)
    rules = []
    mode = data.get("approvalMode")
    if isinstance(mode, str) and mode != "allowlist":
        rules.append(f"approvalMode = {mode}")
    sandbox = data.get("sandbox")
    if isinstance(sandbox, dict):
        network = sandbox.get("networkAccess")
        if isinstance(network, str) and network == "allow_all":
            rules.append("sandbox.networkAccess = allow_all")
        if sandbox.get("mode") == "disabled":
            rules.append("sandbox.mode = disabled")
    for domain in _base.str_list(data.get("webFetchDomainAllowlist")):
        if isinstance(domain, str):
            rules.append(f"WebFetch({domain})")
    return rules


def _autorun_reader(path):
    """Surface autoRun natural-language allow instructions (read-only)."""
    data = _base.load_json(path)
    autorun = data.get("autoRun")
    rules = []
    if isinstance(autorun, dict):
        for instr in _base.str_list(autorun.get("allow_instructions")):
            if isinstance(instr, str):
                rules.append(f"autoRun.allow: {instr}")
    return rules


def _cli_documents(base_dir, scope, label_prefix, cli_name):
    cli = os.path.join(base_dir, cli_name)
    docs = []
    if os.path.exists(cli):
        docs.append(_doc(cli, scope, f"{label_prefix} · CLI allowlist",
                         ("permissions", "allow")))
        info = PermissionDocumentInfo(
            path=cli, scope=scope,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label=f"{label_prefix} · CLI policy (read-only)", editable=False)
        docs.append(_base.ReadOnlyRulesDocument(info, _policy_reader))
    return docs


def _permissions_documents(base_dir, scope, label_prefix):
    perms = os.path.join(base_dir, "permissions.json")
    docs = []
    if os.path.exists(perms):
        docs.append(_doc(perms, scope, f"{label_prefix} · terminal allowlist",
                         ("terminalAllowlist",), prefix="Shell: "))
        docs.append(_doc(perms, scope, f"{label_prefix} · MCP allowlist",
                         ("mcpAllowlist",), prefix="Mcp: "))
        info = PermissionDocumentInfo(
            path=perms, scope=scope,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label=f"{label_prefix} · auto-run instructions (read-only)",
            editable=False)
        docs.append(_base.ReadOnlyRulesDocument(info, _autorun_reader))
    return docs


def discover_user_sources():
    home = os.path.expanduser(os.path.join("~", ".cursor"))
    docs = []
    docs += _cli_documents(home, PermissionScope.USER, "Cursor", "cli-config.json")
    docs += _permissions_documents(home, PermissionScope.USER, "Cursor")
    return tuple(docs)


def discover_project_sources(root):
    base = os.path.join(root, ".cursor")
    docs = []
    docs += _cli_documents(base, PermissionScope.PROJECT, "Cursor (project)",
                           "cli.json")
    docs += _permissions_documents(base, PermissionScope.PROJECT,
                                   "Cursor (project)")
    return tuple(docs)
