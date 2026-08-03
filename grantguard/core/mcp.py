"""Model Context Protocol server definitions as standing grants.

An MCP server is a capability the agent holds continuously: it is configured
once and then available on every run, which is the same shape as an entry in an
allow list. Two things about that configuration matter to an audit.

The first is the credential. A stdio server carries its secret in ``env`` or in
``args``; an HTTP or SSE server carries it in ``headers`` or inside the ``url``
itself, as a query parameter or as userinfo before the host. Those are the
places a token actually ends up in practice, and they sit in plain text in a
file that is often committed to a repository.

The second is where the definition came from. A project-scoped ``.mcp.json``
travels with a checkout, so cloning a repository can hand an agent a new server
it will use without anyone re-approving it.

This module flattens both into the shared rule-string vocabulary so the
existing detectors classify them.

What that detection does and does not promise, stated precisely because the
difference matters to anyone relying on it: a finding requires the *value* to
look like a credential — a recognized vendor prefix, a JWT, a credential in a
URL's query string or userinfo — or a naming cue on the key holding it paired
with a value of plausible length. A naming cue alone is never enough: writing
``"API_KEY": "${MY_KEY}"`` or leaving the value out is the correct, common way
to configure these servers, and flagging it would bury real findings in noise.

The consequence is a real gap, not a solved problem. A high-entropy credential
stored under a name that carries no cue — ``"MY_CRED": "hunter2hunter2"`` — is
not detected. Closing that needs entropy scoring, which brings its own false
positives; until then this reports what it can recognize, and this paragraph is
the honest statement of the rest.
"""
from collections.abc import Iterable

# Definition keys that identify how the server is reached, in preference order.
_STDIO_KEYS = ("command", "args")
_REMOTE_KEYS = ("url",)


def _joined_args(args) -> str:
    return " ".join(a for a in args if isinstance(a, str)) if isinstance(args, list) else ""


def _target(definition: dict) -> str:
    """Describe how this server is launched or reached, for the inventory rule."""
    url = definition.get("url")
    if isinstance(url, str) and url:
        return url
    command = definition.get("command")
    if isinstance(command, str) and command:
        args = _joined_args(definition.get("args"))
        return f"{command} {args}".strip()
    return "<no command or url>"


def server_rules(name: str, definition, scope: str = "") -> list[str]:
    """Flatten one MCP server definition into rule strings.

    ``scope`` labels where the definition came from (for example a project
    path), so an inventory rule stays distinguishable when the same server name
    is configured in more than one place.
    """
    if not isinstance(name, str) or not name or not isinstance(definition, dict):
        return []
    where = f" @{scope}" if scope else ""
    rules = [f"mcp server {name}{where}: {_target(definition)}"]

    env = definition.get("env")
    if isinstance(env, dict):
        rules.extend(f"mcp {name} env: {key}={value}"
                     for key, value in env.items()
                     if isinstance(key, str) and isinstance(value, str))

    headers = definition.get("headers")
    if isinstance(headers, dict):
        rules.extend(f"mcp {name} header: {key}: {value}"
                     for key, value in headers.items()
                     if isinstance(key, str) and isinstance(value, str))
    return rules


def servers_rules(servers, scope: str = "") -> list[str]:
    """Flatten a whole ``mcpServers`` mapping."""
    if not isinstance(servers, dict):
        return []
    rules: list[str] = []
    for name, definition in servers.items():
        rules.extend(server_rules(name, definition, scope))
    return rules


def trust_rules(names: Iterable, state: str) -> list[str]:
    """Flatten a standing approve/deny list of project MCP servers.

    ``enabledMcpjsonServers`` is an accumulated always-allow list in exactly the
    sense this tool exists to audit — the entries were approved once and stay
    approved — so it is surfaced rather than treated as inert state. The
    disabled list is protective and is surfaced for completeness only.
    """
    if not isinstance(names, list):
        return []
    return [f"mcp trust: {n} = {state}" for n in names if isinstance(n, str)]


def claude_state_rules(data) -> list[str]:
    """Flatten every MCP definition reachable from a ~/.claude.json object.

    Servers appear both at the top level and per project; both are standing
    configuration the agent will use, so both are audited.
    """
    if not isinstance(data, dict):
        return []
    rules = servers_rules(data.get("mcpServers"))
    rules += trust_rules(data.get("enabledMcpjsonServers"), "enabled")
    rules += trust_rules(data.get("disabledMcpjsonServers"), "disabled")

    projects = data.get("projects")
    if isinstance(projects, dict):
        for path, project in projects.items():
            if isinstance(project, dict) and isinstance(path, str):
                rules.extend(servers_rules(project.get("mcpServers"), scope=path))
                rules += trust_rules(project.get("enabledMcpjsonServers"), "enabled")
                rules += trust_rules(project.get("disabledMcpjsonServers"), "disabled")
    return rules


def project_file_rules(data) -> list[str]:
    """Flatten a project ``.mcp.json`` object."""
    if not isinstance(data, dict):
        return []
    return servers_rules(data.get("mcpServers"))
