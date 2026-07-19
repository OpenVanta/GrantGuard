"""Per-agent permission sources for AI coding agents beyond Claude Code.

Each module contributes PermissionDocument implementations plus a
``discover_user_sources()`` function for that agent's user-scope standing
permissions. The registry below is the single wiring point the core discovery
layer consumes; the audit layer stays unaware of concrete agents.
"""
import dataclasses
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
        docs.extend(_tag_agent(module.discover_user_sources(), module.AGENT_NAME))
    return tuple(docs)


def discover_agent_project_sources(root: str) -> tuple[PermissionDocument, ...]:
    """Project-scope permission documents for all agents under ``root``."""
    docs: list[PermissionDocument] = []
    for module in _AGENT_MODULES:
        discover = getattr(module, "discover_project_sources", None)
        if discover is not None:
            docs.extend(_tag_agent(discover(root), module.AGENT_NAME))
    return tuple(docs)


def _tag_agent(docs: Iterable[PermissionDocument], agent: str) -> list[PermissionDocument]:
    """Stamp each document's info with its owning agent (info is frozen, so
    replace it in place — the document object itself is mutable)."""
    tagged: list[PermissionDocument] = []
    for doc in docs:
        doc.info = dataclasses.replace(doc.info, agent=agent)
        tagged.append(doc)
    return tagged


def agent_names() -> tuple[str, ...]:
    return tuple(m.AGENT_NAME for m in _AGENT_MODULES)


def _flatten(groups: Iterable[Iterable[PermissionDocument]]) -> tuple[PermissionDocument, ...]:
    out: list[PermissionDocument] = []
    for group in groups:
        out.extend(group)
    return tuple(out)
