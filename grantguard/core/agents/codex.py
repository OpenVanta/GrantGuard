"""OpenAI Codex CLI standing permissions.

Sources audited (all read-only: Codex configs are TOML that users comment
heavily, and a stdlib rewrite would destroy comments — mirroring the
~/.claude.json precedent, grants are surfaced for visibility, never
rewritten):

- ``~/.codex/config.toml`` — ``approval_policy``, ``sandbox_mode``,
  ``[sandbox_workspace_write]`` (``network_access``, ``writable_roots``),
  ``[projects."<path>"] trust_level``, and any ``[profiles.<name>]``
  overrides of the same keys.
- ``~/.codex/rules/*.rules`` — Starlark execpolicy command rules; only
  ``decision = "allow"`` prefix rules are standing grants (``prompt`` /
  ``forbidden`` are protective).
"""
import glob
import os
import re

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base
from .. import tomlread

AGENT_NAME = "Codex"

# One prefix_rule(...) call; pattern list captured lazily, bounded.
_PREFIX_RULE = re.compile(
    r"prefix_rule\s*\(\s*(?P<body>[^()]{0,2000}(?:\([^()]{0,500}\)[^()]{0,2000}){0,10})\)",
    re.DOTALL)
_DECISION = re.compile(r"decision\s*=\s*\"(allow|prompt|forbidden)\"")
_PATTERN = re.compile(r"pattern\s*=\s*(\[[^\]]{0,1000}\])", re.DOTALL)


def _policy_rules(data, prefix=""):
    """Flatten permission-relevant keys of one config table into rule text."""
    rules = []
    approval = data.get("approval_policy")
    if isinstance(approval, str):
        rules.append(f"{prefix}approval_policy = {approval}")
    sandbox = data.get("sandbox_mode")
    if isinstance(sandbox, str):
        rules.append(f"{prefix}sandbox_mode = {sandbox}")
    ws = data.get("sandbox_workspace_write")
    if isinstance(ws, dict):
        if ws.get("network_access") is True:
            rules.append(f"{prefix}sandbox_workspace_write.network_access = true")
        for root in _base.str_list(ws.get("writable_roots")):
            if isinstance(root, str):
                rules.append(f"{prefix}writable_root: {root}")
    return rules


def _config_reader(path):
    data = tomlread.load_toml(_base.read_text(path))
    rules = _policy_rules(data)
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj in projects.items():
            if isinstance(proj, dict) and isinstance(proj.get("trust_level"), str):
                rules.append(f"trust: {proj_path} = {proj['trust_level']}")
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for name, profile in profiles.items():
            if isinstance(profile, dict):
                rules.extend(_policy_rules(profile, prefix=f"profile.{name}: "))
    return rules


def _rules_reader(path):
    """Extract standing 'allow' prefix rules from a Starlark execpolicy file."""
    text = _base.read_text(path)
    rules = []
    for match in _PREFIX_RULE.finditer(text[:_base.MAX_CONFIG_BYTES]):
        body = match.group("body")
        decision = _DECISION.search(body)
        if not decision or decision.group(1) != "allow":
            continue    # prompt/forbidden are protective, not grants
        pattern = _PATTERN.search(body)
        argv = pattern.group(1) if pattern else "<unparsed pattern>"
        argv = re.sub(r"\s+", " ", argv).strip()
        rules.append(f"execpolicy allow: {argv}")
    return rules


def _read_only_doc(path, label, reader):
    info = PermissionDocumentInfo(
        path=path, scope=PermissionScope.USER,
        discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
        label=label, editable=False)
    return _base.ReadOnlyRulesDocument(info, reader)


def discover_user_sources():
    home = os.path.expanduser(os.path.join("~", ".codex"))
    docs = []
    config = os.path.join(home, "config.toml")
    if os.path.exists(config):
        docs.append(_read_only_doc(
            config, "Codex (~/.codex/config.toml · read-only)", _config_reader))
    for rules_path in sorted(glob.glob(os.path.join(home, "rules", "*.rules"))):
        base = os.path.basename(rules_path)
        docs.append(_read_only_doc(
            rules_path, f"Codex execpolicy ({base} · read-only)", _rules_reader))
    return tuple(docs)
