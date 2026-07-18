"""Pi (pi.dev / earendil-works) standing permissions.

Pi has no command allowlist by design — once running, its tools execute
without prompting. Its standing-permission surface is PROJECT TRUST: whether
a project's own config, extensions, skills, and system-prompt overrides load
(and its packages auto-install). Sources audited (both strict JSON, editable):

- ``~/.pi/agent/trust.json`` — flat map of absolute directory paths to
  booleans. ``true`` entries are standing grants (an ancestor grant trusts
  every project beneath it); ``false`` entries are protective denies and are
  not surfaced.
- ``~/.pi/agent/settings.json`` — ``defaultProjectTrust: "always"`` (silently
  trusts every project, including in non-interactive modes) plus the standing
  code-loading arrays ``packages`` / ``extensions`` / ``skills``.
"""
import os

from ..types import (
    DiscoveryMethod, PermissionDocumentInfo, PermissionScope,
)
from . import _base

AGENT_NAME = "Pi"

_LOAD_ARRAYS = ("packages", "extensions", "skills")


def _trust_extract(data):
    pairs = []
    for path in sorted(k for k, v in data.items()
                       if isinstance(k, str) and v is True):
        def remover(d, key=path):
            d.pop(key, None)
        pairs.append((f"trust: {path} = true", remover))
    return pairs


def _settings_extract(data):
    pairs = []
    if data.get("defaultProjectTrust") == "always":
        def remove_default(d):
            d.pop("defaultProjectTrust", None)
        pairs.append(("defaultProjectTrust = always", remove_default))
    for array_key in _LOAD_ARRAYS:
        for entry in _base.str_list(data.get(array_key)):
            if not isinstance(entry, str):
                continue

            def remover(d, key=array_key, value=entry):
                values = d.get(key)
                if isinstance(values, list) and value in values:
                    values.remove(value)
            pairs.append((f"{array_key[:-1]}: {entry}", remover))
    return pairs


def discover_user_sources():
    agent_dir = os.path.expanduser(os.path.join("~", ".pi", "agent"))
    docs = []
    trust = os.path.join(agent_dir, "trust.json")
    if os.path.exists(trust):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=trust, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Pi · project trust", editable=True), _trust_extract))
    settings = os.path.join(agent_dir, "settings.json")
    if os.path.exists(settings):
        docs.append(_base.MappedJsonGrantDocument(PermissionDocumentInfo(
            path=settings, scope=PermissionScope.USER,
            discovered_by=DiscoveryMethod.PRECEDENCE_CHAIN,
            label="Pi · settings grants", editable=True), _settings_extract))
    return tuple(docs)
