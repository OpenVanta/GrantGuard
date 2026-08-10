"""GitHub Copilot standing permissions — CLI and VS Code agent surfaces.

Sources audited (schemas from GitHub Docs cli-config-dir-reference /
allowing-tools and VS Code v1.102-1.103 release notes + copilot/security):

- ``~/.copilot/permissions-config.json`` — the CLI's saved tool-approval store
  (strict JSON, machine-written). ``locations.<abs-path>.tool_approvals[]``
  holds per-directory grants (``commands`` with `commandIdentifiers`, blanket
  ``read``/``write``/``memory``, ``mcp`` server/tool). Editable: individual
  approvals rebuild the JSON, preserving every other location.
- ``~/.copilot/settings.json`` — JSONC user config: ``allowedUrls`` (standing
  URL grants) surfaced read-only (comments would be lost on a stdlib rewrite);
  ``deniedUrls`` and ``permissions.disableBypassPermissionsMode`` are
  protective and not surfaced.
- ``~/.copilot/config.json`` — auto-managed state: ``trustedFolders`` grants,
  read-only.
- ``~/.copilot/mcp-config.json`` — registered MCP servers, read-only.
- VS Code user + workspace ``settings.json`` (JSONC, read-only): agent-mode
  ``chat.tools.global.autoApprove`` (blanket bypass), ``chat.tools.terminal
  .autoApprove`` allow entries, and the deprecated
  ``github.copilot.chat.agent.terminal.allowList``.
- Repo ``.github/copilot/settings.local.json`` / ``settings.json`` and
  workspace ``.vscode/settings.json`` at project scope.

Cloud-side org/MDM policy is out of scope (no local file to audit).
"""
import os
import platform

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base


AGENT_NAME = "GitHub Copilot"


# ── Copilot CLI: permissions-config.json (editable) ──────────────────────────
def _approval_text(loc_label, approval):
    kind = approval.get("kind")
    if kind == "mcp":
        server = approval.get("serverName", "?")
        tool = approval.get("toolName")
        return [f"tool-approval [{loc_label}]: mcp {server}:{tool or '*'}"]
    if kind in ("read", "write", "memory"):
        return [f"tool-approval [{loc_label}]: {kind}"]
    if kind == "custom-tool":
        return [f"tool-approval [{loc_label}]: custom-tool {approval.get('toolName', '?')}"]
    return [f"tool-approval [{loc_label}]: {kind}"] if isinstance(kind, str) else []


def _cli_permissions_extract(data):
    """Editable grants from permissions-config.json locations map."""
    pairs = []
    locations = data.get("locations")
    if not isinstance(locations, dict):
        return pairs
    for loc, entry in locations.items():
        if not isinstance(loc, str) or not isinstance(entry, dict):
            continue
        label = os.path.basename(loc.rstrip("/")) or loc
        approvals = entry.get("tool_approvals")
        if isinstance(approvals, list):
            for approval in approvals:
                if not isinstance(approval, dict):
                    continue
                if approval.get("kind") == "commands":
                    pairs.extend(_command_pairs(loc, label, approval))
                    continue
                for text in _approval_text(label, approval):
                    def remover(d, loc=loc, target=approval):
                        node = d.get("locations", {}).get(loc, {})
                        arr = node.get("tool_approvals")
                        if isinstance(arr, list) and target in arr:
                            arr.remove(target)
                    pairs.append((text, remover))
        for directory in _base.str_list(entry.get("allowed_directories")):
            def remove_dir(d, loc=loc, value=directory):
                node = d.get("locations", {}).get(loc, {})
                arr = node.get("allowed_directories")
                if isinstance(arr, list) and value in arr:
                    arr.remove(value)
            pairs.append((f"allowed-directory [{label}]: {directory}",
                          remove_dir))
    return pairs


def _command_pairs(loc, label, approval):
    """One (text, remover) per command identifier. The remover drops only that
    identifier, deleting the whole approval object only once it is empty — so
    removing one grant never silently drops its siblings."""
    pairs = []
    for cmd in _base.str_list(approval.get("commandIdentifiers")):
        def remover(d, loc=loc, target=approval, cmd=cmd):
            node = d.get("locations", {}).get(loc, {})
            arr = node.get("tool_approvals")
            if not isinstance(arr, list) or target not in arr:
                return
            ids = target.get("commandIdentifiers")
            if isinstance(ids, list) and cmd in ids:
                ids.remove(cmd)
                if not ids:
                    arr.remove(target)
        pairs.append((f"tool-approval [{label}]: command {cmd}", remover))
    return pairs


# ── Read-only surfaces ───────────────────────────────────────────────────────
def _cli_settings_reader(path):
    data = _base.load_json(path, jsonc=True)
    return [f"allowedUrl: {url}"
            for url in _base.str_list(data.get("allowedUrls"))]


def _config_state_reader(path):
    data = _base.load_json(path)
    return [f"trustedFolder: {p}"
            for p in _base.str_list(data.get("trustedFolders"))]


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
                target = server.get("command") or server.get("url") \
                    or server.get("serverUrl") or ""
            rules.append(f"mcp server: {name}" + (f" ({target})" if target else ""))
    return rules


def _vscode_reader(path):
    """Agent-mode terminal/global auto-approve from a VS Code settings file."""
    data = _base.load_json(path, jsonc=True)
    rules = []
    if data.get("chat.tools.global.autoApprove") is True:
        rules.append("chat.tools.global.autoApprove = true")
    auto = data.get("chat.tools.terminal.autoApprove")
    if isinstance(auto, dict):
        for cmd, val in auto.items():
            if not isinstance(cmd, str):
                continue
            approved = val is True or (isinstance(val, dict)
                                       and val.get("approve") is True)
            if approved:
                rules.append(f"terminal.autoApprove: {cmd}")
    legacy = data.get("github.copilot.chat.agent.terminal.allowList")
    if isinstance(legacy, dict):
        for cmd, val in legacy.items():
            if isinstance(cmd, str) and val is True:
                rules.append(f"terminal.allowList: {cmd}")
    return rules


def _ro(path, scope, label, reader):
    return _base.ReadOnlyRulesDocument(PermissionDocumentInfo(
        path=path, scope=scope, discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
        label=label, editable=False), reader)


def _vscode_user_settings_path():
    if platform.system() == "Darwin":
        base = os.path.expanduser(os.path.join(
            "~", "Library", "Application Support"))
    elif platform.system() == "Windows":
        base = os.environ.get("APPDATA", os.path.expanduser("~"))
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
            os.path.join("~", ".config"))
    return os.path.join(base, "Code", "User", "settings.json")


def discover_user_sources():
    home_copilot = os.path.expanduser(os.path.join("~", ".copilot"))
    docs = []

    perms = os.path.join(home_copilot, "permissions-config.json")
    if os.path.exists(perms):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=perms, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Copilot CLI · tool approvals", editable=True),
            _cli_permissions_extract))

    settings = os.path.join(home_copilot, "settings.json")
    if os.path.exists(settings):
        docs.append(_ro(settings, PermissionScope.USER,
                        "Copilot CLI · allowed URLs (read-only)",
                        _cli_settings_reader))

    config = os.path.join(home_copilot, "config.json")
    if os.path.exists(config):
        docs.append(_ro(config, PermissionScope.USER,
                        "Copilot CLI · trusted folders (read-only)",
                        _config_state_reader))

    mcp = os.path.join(home_copilot, "mcp-config.json")
    if os.path.exists(mcp):
        docs.append(_ro(mcp, PermissionScope.USER,
                        "Copilot CLI · MCP servers (read-only)", _mcp_reader))

    vscode = _vscode_user_settings_path()
    if os.path.exists(vscode):
        docs.append(_ro(vscode, PermissionScope.USER,
                        "Copilot (VS Code) · agent auto-approve (read-only)",
                        _vscode_reader))
    return tuple(docs)


def discover_project_sources(root):
    docs = []
    repo_settings = os.path.join(root, ".github", "copilot", "settings.json")
    if os.path.exists(repo_settings):
        docs.append(_ro(repo_settings, PermissionScope.PROJECT,
                        "Copilot CLI (repo) · allowed URLs (read-only)",
                        _cli_settings_reader))
    repo_local = os.path.join(root, ".github", "copilot", "settings.local.json")
    if os.path.exists(repo_local):
        docs.append(_ro(repo_local, PermissionScope.PROJECT_LOCAL,
                        "Copilot CLI (repo-local) · allowed URLs (read-only)",
                        _cli_settings_reader))
    vscode_ws = os.path.join(root, ".vscode", "settings.json")
    if os.path.exists(vscode_ws):
        docs.append(_ro(vscode_ws, PermissionScope.PROJECT,
                        "Copilot (VS Code workspace) · agent auto-approve (read-only)",
                        _vscode_reader))
    return tuple(docs)
