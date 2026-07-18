"""Hermes Agent (Nous Research) standing permissions.

Sources audited (both read-only: Hermes rewrites config.yaml itself and the
stdlib has no comment-safe YAML writer; the .env file is a secret store that
must never be rewritten by an auditor):

- ``~/.hermes/config.yaml`` (or ``$HERMES_HOME/config.yaml``) —
  ``command_allowlist`` entries (permanent dangerous-command approvals),
  ``approvals.mode: off`` (disables approval prompts),
  ``approvals.cron_mode: approve`` (unattended auto-approval), and
  ``delegation.subagent_auto_approve``. The protective ``approvals.deny``
  list is not a grant and is not surfaced.
- ``~/.hermes/.env`` — ONLY named permission-policy keys are surfaced:
  ``HERMES_YOLO_MODE`` and the gateway authorization keys
  (``*_ALLOW_ALL_USERS`` values; ``*_ALLOWED_USERS`` as an ID **count**,
  never the IDs). All other keys are secrets and are never read into rule
  text.
"""
import os
import re

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base
from .. import yamlread

AGENT_NAME = "Hermes"

_ALLOW_ALL = re.compile(r"^(?:GATEWAY|[A-Z_]+)_ALLOW_ALL_USERS$")
_ALLOWED_USERS = re.compile(r"^(?:GATEWAY|[A-Z_]+)_ALLOWED_USERS$")


def _hermes_home() -> str:
    return os.environ.get("HERMES_HOME") or os.path.expanduser(
        os.path.join("~", ".hermes"))


def _config_reader(path):
    data = yamlread.load_yaml(_base.read_text(path))
    rules = []
    for entry in _base.str_list(data.get("command_allowlist")):
        if isinstance(entry, str):
            rules.append(f"command_allowlist: {entry}")
    approvals = data.get("approvals")
    if isinstance(approvals, dict):
        # YAML 1.1 parses an unquoted `off` as boolean False, so the disabled-
        # approvals signal arrives as either the string "off" or False.
        mode = approvals.get("mode")
        if mode is False or mode == "off":
            rules.append("approvals.mode = off")
        if approvals.get("cron_mode") == "approve":
            rules.append("approvals.cron_mode = approve")
    delegation = data.get("delegation")
    if isinstance(delegation, dict) and delegation.get(
            "subagent_auto_approve") is True:
        rules.append("delegation.subagent_auto_approve = true")
    return rules


def _env_reader(path):
    """Surface ONLY permission-policy env keys; everything else is secret."""
    rules = []
    for line in _base.read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("\"'")
        if key == "HERMES_YOLO_MODE" and value in ("1", "true", "True"):
            rules.append("env: HERMES_YOLO_MODE=1")
        elif _ALLOW_ALL.match(key) and value.lower() in ("1", "true", "yes"):
            rules.append(f"env: {key}=true")
        elif _ALLOWED_USERS.match(key) and value:
            count = len([v for v in value.split(",") if v.strip()])
            rules.append(f"env: {key} = <{count} authorized id(s)>")
    return rules


def discover_user_sources():
    home = _hermes_home()
    docs = []
    config = os.path.join(home, "config.yaml")
    if os.path.exists(config):
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=config, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Hermes (~/.hermes/config.yaml · read-only)",
            editable=False), _config_reader))
    env = os.path.join(home, ".env")
    if os.path.exists(env):
        docs.append(_base.ReadOnlyRulesDocument(PermissionDocumentInfo(
            path=env, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Hermes (~/.hermes/.env · policy keys only · read-only)",
            editable=False), _env_reader))
    return tuple(docs)
