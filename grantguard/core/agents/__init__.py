"""Per-agent permission sources for AI coding agents beyond Claude Code.

Each module contributes PermissionDocument implementations plus a
``discover_user_sources()`` function for that agent's user-scope standing
permissions. The registry below is the single wiring point the core discovery
layer consumes; the audit layer stays unaware of concrete agents.
"""
from collections.abc import Iterable

from ..types import PermissionDocument
from . import (
    antigravity, codex, copilot, cursor, hermes, opencode, openclaw, pi,
    windsurf,
)

# Display order in reports: alphabetical by agent name.
_AGENT_MODULES = (antigravity, codex, copilot, cursor, hermes, opencode,
                  openclaw, pi, windsurf)


def discover_agent_user_sources() -> tuple[PermissionDocument, ...]:
    """User-scope permission documents across all supported agents that exist."""
    docs: list[PermissionDocument] = []
    for module in _AGENT_MODULES:
        docs.extend(module.discover_user_sources())
    return tuple(docs)


def discover_agent_project_sources(root: str) -> tuple[PermissionDocument, ...]:
    """Project-scope permission documents for all agents under ``root``."""
    docs: list[PermissionDocument] = []
    for module in _AGENT_MODULES:
        discover = getattr(module, "discover_project_sources", None)
        if discover is not None:
            docs.extend(discover(root))
    return tuple(docs)


def agent_names() -> tuple[str, ...]:
    return tuple(m.AGENT_NAME for m in _AGENT_MODULES)


def _flatten(groups: Iterable[Iterable[PermissionDocument]]) -> tuple[PermissionDocument, ...]:
    out: list[PermissionDocument] = []
    for group in groups:
        out.extend(group)
    return tuple(out)
