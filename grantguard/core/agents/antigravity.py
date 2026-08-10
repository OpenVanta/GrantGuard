"""Google Antigravity standing permissions.

Antigravity's agent-side configuration (Cascade heritage) lives under
``~/.gemini/config/``, not the Electron profile directory. Sources audited:

- ``~/.gemini/config/config.json`` — ``userSettings`` (protojson): the
  ``allowedCommands`` terminal allowlist and ``globalPermissionGrants.allow``
  arrays are editable grants (strict machine-written JSON; removal makes the
  agent ask again, mirroring the Claude settings semantics). Policy enums
  (``autoExecutionPolicy`` auto/eager/turbo modes, ``artifactReviewMode``
  TURBO, ``internetAccessPolicy`` ALLOW, ``sandboxAllowNetwork``,
  gitignore/non-workspace file access) are surfaced read-only.
  ``deniedCommands`` and ``ask``/``deny`` grant lists are protective and not
  surfaced.
- ``~/.gemini/config/projects/*.json`` — project-scoped ``permissionGrants``
  and ``settings`` overrides, surfaced read-only (files are keyed by opaque
  project ids and rewritten by the app).
- ``~/.gemini/config/mcp_config.json`` — registered MCP servers (a standing
  capability grant per server), read-only; env values may hold secrets and
  are never read into rule text.
"""
import glob
import os

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "Antigravity"

# autoExecutionPolicy values that auto-run commands without review.
_AUTO_EXECUTION_GRANTS = (
    "CASCADE_COMMANDS_AUTO_EXECUTION_AUTO",
    "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
    "CASCADE_COMMANDS_AUTO_EXECUTION_PROCEED_IN_SANDBOX",
)


def _settings(data):
    settings = data.get("userSettings")
    return settings if isinstance(settings, dict) else {}


def _grants_extract(data):
    """Editable grants: allowedCommands + globalPermissionGrants.allow."""
    pairs = []
    settings = _settings(data)
    for cmd in _base.str_list(settings.get("allowedCommands")):
        if not isinstance(cmd, str):
            continue

        def remove_cmd(d, value=cmd):
            values = _settings(d).get("allowedCommands")
            if isinstance(values, list) and value in values:
                values.remove(value)
        pairs.append((f"command: {cmd}", remove_cmd))
    grants = settings.get("globalPermissionGrants")
    if isinstance(grants, dict):
        for grant in _base.str_list(grants.get("allow")):
            if not isinstance(grant, str):
                continue

            def remove_grant(d, value=grant):
                node = _settings(d).get("globalPermissionGrants")
                values = node.get("allow") if isinstance(node, dict) else None
                if isinstance(values, list) and value in values:
                    values.remove(value)
            pairs.append((f"grant: {grant}", remove_grant))
    return pairs


def _policy_reader(path):
    """Read-only policy rules from userSettings enums/booleans."""
    settings = _settings(_base.load_json(path))
    rules = []
    policy = settings.get("autoExecutionPolicy")
    if policy in _AUTO_EXECUTION_GRANTS:
        rules.append(f"autoExecutionPolicy = {policy}")
    if settings.get("artifactReviewMode") == "ARTIFACT_REVIEW_MODE_TURBO":
        rules.append("artifactReviewMode = TURBO")
    if settings.get("internetAccessPolicy") == "AGENT_SETTING_POLICY_ALLOW":
        rules.append("internetAccessPolicy = ALLOW")
    for flag in ("sandboxAllowNetwork", "allowAgentAccessNonWorkspaceFiles",
                 "allowAgentAccessGitignoreFiles",
                 "allowCascadeAccessGitignoreFiles", "remoteControlEnabled"):
        if settings.get(flag) is True:
            rules.append(f"{flag} = true")
    return rules


def _project_reader(path):
    data = _base.load_json(path)
    rules = []
    grants = data.get("permissionGrants")
    if isinstance(grants, dict):
        for grant in _base.str_list(grants.get("allow")):
            if isinstance(grant, str):
                rules.append(f"grant: {grant}")
    settings = data.get("settings")
    if isinstance(settings, dict):
        if settings.get("autoExecutionPolicy") in _AUTO_EXECUTION_GRANTS:
            rules.append(
                f"autoExecutionPolicy = {settings['autoExecutionPolicy']}")
        for key in ("fileAccessPolicy", "internetPolicy"):
            if settings.get(key) == "ALLOW":
                rules.append(f"{key} = ALLOW")
    return rules


def _mcp_reader(path):
    data = _base.load_json(path)
    servers = data.get("mcpServers")
    rules = []
    if isinstance(servers, dict):
        for name, server in servers.items():
            if not isinstance(name, str) or not isinstance(server, dict):
                continue
            target = server.get("command") or server.get("serverUrl") or "?"
            rules.append(f"mcp server: {name} ({target})")
    return rules


def discover_user_sources():
    config_dir = os.path.expanduser(os.path.join("~", ".gemini", "config"))
    docs = []
    config = os.path.join(config_dir, "config.json")
    if os.path.exists(config):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=config, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Antigravity · command/permission grants", editable=True),
            _grants_extract))
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=config, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Antigravity · policy (read-only)", editable=False),
            _policy_reader))
    for proj in sorted(glob.glob(os.path.join(config_dir, "projects", "*.json"))):
        base = os.path.basename(proj)
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=proj, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label=f"Antigravity · project {base} (read-only)", editable=False),
            _project_reader))
    mcp = os.path.join(config_dir, "mcp_config.json")
    if os.path.exists(mcp):
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=mcp, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Antigravity · MCP servers (read-only)", editable=False),
            _mcp_reader))
    return tuple(docs)
