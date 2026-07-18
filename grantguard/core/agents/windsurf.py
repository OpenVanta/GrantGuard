"""Windsurf (Cascade agent, formerly Codeium; now Cognition/Devin) permissions.

All sources are surfaced read-only: the settings file is VS Code-fork JSONC
(a stdlib rewrite would destroy comments), and the MCP config is surfaced for
visibility like the other agents' server registries.

Sources audited (schemas from docs.devin.ai/desktop — terminal, cascade/mcp):

- ``~/Library/Application Support/Windsurf/User/settings.json`` (macOS; the
  XDG/APPDATA equivalents elsewhere) — ``windsurf.autoExecutionPolicy``
  (``turbo`` auto-runs everything except the deny list), and
  ``windsurf.cascadeCommandsAllowList`` (commands that always auto-execute).
  ``windsurf.cascadeCommandsDenyList`` is protective and not surfaced.
- ``~/.codeium/windsurf/mcp_config.json`` — registered MCP servers (each a
  standing capability grant), read-only; env values never enter rule text.
"""
import os
import platform

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "Windsurf"

# autoExecutionPolicy values that auto-run commands. "turbo" runs everything
# except the deny list; "auto" is model-judgment soft-autonomy. Exact
# non-"off" enum strings are vendor-undocumented — match the likely tokens.
_AUTO_POLICIES = ("turbo", "auto")


def _settings_reader(path):
    data = _base.load_json(path, jsonc=True)
    rules = []
    policy = data.get("windsurf.autoExecutionPolicy")
    if isinstance(policy, str) and policy.lower() in _AUTO_POLICIES:
        rules.append(f"autoExecutionPolicy = {policy.lower()}")
    for cmd in _base.str_list(data.get("windsurf.cascadeCommandsAllowList")):
        if isinstance(cmd, str):
            rules.append(f"cascadeAllow: {cmd}")
    return rules


def _mcp_reader(path):
    data = _base.load_json(path)
    servers = data.get("mcpServers")
    rules = []
    if isinstance(servers, dict):
        for name, server in servers.items():
            if not isinstance(name, str):
                continue
            target = ""
            if isinstance(server, dict):
                target = server.get("command") or server.get("serverUrl") \
                    or server.get("url") or ""
            rules.append(f"mcp server: {name}" + (f" ({target})" if target else ""))
    return rules


def _settings_path():
    if platform.system() == "Darwin":
        base = os.path.expanduser(os.path.join(
            "~", "Library", "Application Support"))
    elif platform.system() == "Windows":
        base = os.environ.get("APPDATA", os.path.expanduser("~"))
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
            os.path.join("~", ".config"))
    return os.path.join(base, "Windsurf", "User", "settings.json")


def _ro(path, scope, label, reader):
    return _base.ReadOnlyRulesDocument(PermissionDocumentInfo(
        path=path, scope=scope, discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
        label=label, editable=False), reader)


def discover_user_sources():
    docs = []
    settings = _settings_path()
    if os.path.exists(settings):
        docs.append(_ro(settings, PermissionScope.USER,
                        "Windsurf · Cascade auto-execution (read-only)",
                        _settings_reader))
    mcp = os.path.expanduser(os.path.join(
        "~", ".codeium", "windsurf", "mcp_config.json"))
    if os.path.exists(mcp):
        docs.append(_ro(mcp, PermissionScope.USER,
                        "Windsurf · MCP servers (read-only)", _mcp_reader))
    return tuple(docs)


def discover_project_sources(root):
    docs = []
    mcp = os.path.join(root, ".windsurf", "mcp_config.json")
    if os.path.exists(mcp):
        docs.append(_ro(mcp, PermissionScope.PROJECT,
                        "Windsurf (project) · MCP servers (read-only)",
                        _mcp_reader))
    return tuple(docs)
