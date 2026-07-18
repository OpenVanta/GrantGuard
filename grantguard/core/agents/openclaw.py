"""OpenClaw (openclaw.ai; formerly Clawdbot/Moltbot) standing permissions.

Sources audited:

- ``~/.openclaw/openclaw.json`` (``$OPENCLAW_CONFIG_PATH`` /
  ``$OPENCLAW_STATE_DIR`` override; legacy ``~/.clawdbot`` recognized) —
  JSON5 config, surfaced READ-ONLY (comments/JSON5 do not round-trip through
  the stdlib json writer). Flattened grants: ``tools.exec.security = full``
  (unrestricted shell — also the code default), ``tools.exec.ask = off``,
  ``tools.elevated.enabled`` with ``allowFrom`` senders, ``tools.allow[]``,
  ``tools.fs.workspaceOnly = false``, channel ``dmPolicy = open`` admission,
  ``gateway.auth.mode = none``, ``gateway.nodes.pairing.autoApproveCidrs``,
  and ``plugins.allow[]`` in-process plugin trust. ``tools.*.deny`` and
  ``dmPolicy = allowlist``/``pairing`` are protective and not surfaced.
- ``~/.openclaw/exec-approvals.json`` — strict-JSON host-local approval store.
  ``agents.<id>.allowlist[]`` binary/command patterns are editable grants
  (removal rebuilds the JSON); ``defaults.security = full`` /
  ``defaults.ask = off`` are surfaced as policy grants.

The gateway auth token/password and socket token are never read into rule
text.
"""
import os

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "OpenClaw"


def _dig(data, *keys):
    node = data
    for key in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _config_reader(path):
    """Read-only grants from openclaw.json (parsed as JSONC/JSON subset)."""
    data = _base.load_json(path, jsonc=True)
    rules = []

    exec_cfg = _dig(data, "tools", "exec")
    if isinstance(exec_cfg, dict):
        if exec_cfg.get("security") == "full":
            rules.append("tools.exec.security = full")
        if exec_cfg.get("mode") == "full":
            rules.append("tools.exec.mode = full")
        if exec_cfg.get("ask") == "off":
            rules.append("tools.exec.ask = off")

    elevated = _dig(data, "tools", "elevated")
    if isinstance(elevated, dict) and elevated.get("enabled") is True:
        allow_from = elevated.get("allowFrom")
        count = sum(len(v) for v in allow_from.values()
                    if isinstance(v, list)) if isinstance(allow_from, dict) else 0
        rules.append(f"tools.elevated.enabled = true (<{count} sender(s)>)")

    for tool in _base.str_list(_dig(data, "tools", "allow")):
        rules.append(f"tools.allow: {tool}")

    if _dig(data, "tools", "fs", "workspaceOnly") is False:
        rules.append("tools.fs.workspaceOnly = false")

    channels = data.get("channels")
    if isinstance(channels, dict):
        for provider, cfg in channels.items():
            if isinstance(cfg, dict) and cfg.get("dmPolicy") == "open":
                rules.append(f"channel {provider}.dmPolicy = open")
            if isinstance(cfg, dict) and cfg.get("groupPolicy") == "open":
                rules.append(f"channel {provider}.groupPolicy = open")

    if _dig(data, "gateway", "auth", "mode") == "none":
        rules.append("gateway.auth.mode = none")
    for cidr in _base.str_list(
            _dig(data, "gateway", "nodes", "pairing", "autoApproveCidrs")):
        rules.append(f"gateway.nodes.autoApproveCidr: {cidr}")

    for plugin in _base.str_list(_dig(data, "plugins", "allow")):
        rules.append(f"plugins.allow: {plugin}")
    return rules


def _approvals_defaults_reader(path):
    data = _base.load_json(path)
    rules = []
    defaults = data.get("defaults")
    if isinstance(defaults, dict):
        if defaults.get("security") == "full":
            rules.append("exec-approvals.defaults.security = full")
        if defaults.get("ask") == "off":
            rules.append("exec-approvals.defaults.ask = off")
        if defaults.get("autoAllowSkills") is True:
            rules.append("exec-approvals.defaults.autoAllowSkills = true")
    return rules


def _approvals_allowlist_extract(data):
    """Editable per-agent allowlist patterns in exec-approvals.json."""
    pairs = []
    agents = data.get("agents")
    if not isinstance(agents, dict):
        return pairs
    for agent_id, cfg in agents.items():
        if not isinstance(agent_id, str) or not isinstance(cfg, dict):
            continue
        allowlist = cfg.get("allowlist")
        if not isinstance(allowlist, list):
            continue
        for entry in allowlist:
            if not isinstance(entry, dict):
                continue
            pattern = entry.get("pattern")
            if not isinstance(pattern, str):
                continue
            arg = entry.get("argPattern")
            text = f"exec-approval [{agent_id}]: {pattern}" + (
                f" (args ~ {arg})" if isinstance(arg, str) else "")

            def remover(d, aid=agent_id, target=entry):
                arr = d.get("agents", {}).get(aid, {}).get("allowlist")
                if isinstance(arr, list) and target in arr:
                    arr.remove(target)
            pairs.append((text, remover))
    return pairs


def _config_path() -> str:
    explicit = os.environ.get("OPENCLAW_CONFIG_PATH")
    if explicit:
        return os.path.expanduser(explicit)
    state = os.environ.get("OPENCLAW_STATE_DIR")
    if state:
        return os.path.join(os.path.expanduser(state), "openclaw.json")
    return os.path.expanduser(os.path.join("~", ".openclaw", "openclaw.json"))


def _state_dir() -> str:
    state = os.environ.get("OPENCLAW_STATE_DIR")
    if state:
        return os.path.expanduser(state)
    return os.path.dirname(_config_path())


def discover_user_sources():
    docs = []
    config = _config_path()
    # Fall back to the legacy directory if the primary is absent.
    if not os.path.exists(config):
        legacy = os.path.expanduser(os.path.join("~", ".clawdbot", "openclaw.json"))
        if os.path.exists(legacy):
            config = legacy
    if os.path.exists(config):
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=config, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="OpenClaw (openclaw.json · read-only)", editable=False),
            _config_reader))

    approvals = os.path.join(_state_dir(), "exec-approvals.json")
    if os.path.exists(approvals):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=approvals, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="OpenClaw · exec approvals", editable=True),
            _approvals_allowlist_extract))
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=approvals, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="OpenClaw · exec-approval defaults (read-only)",
            editable=False), _approvals_defaults_reader))
    return tuple(docs)
