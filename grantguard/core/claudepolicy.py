"""Claude settings keys that grant standing power outside ``permissions.allow``.

``permissions.allow`` is the list users think of as "my permissions", and it is
the only thing GrantGuard classified for a long time. Several sibling keys in
the same ``settings.json`` grant as much standing power or more, and they are
invisible to a reader that only walks the allow array:

- ``permissions.defaultMode`` — ``bypassPermissions`` skips the permission
  prompt entirely, so the allow list stops being the boundary at all.
- ``hooks`` — shell commands the agent runs automatically on tool events. A
  hook is standing auto-execution that no allow rule has to mention.
- ``apiKeyHelper`` — a command run to produce a credential.
- ``env`` — environment applied to the agent's own process, which can hold a
  literal credential or redirect where the agent sends its traffic.
- ``permissions.additionalDirectories`` — filesystem reach beyond the project.

This module flattens those keys into the same rule-string vocabulary every
other source emits, so the existing detector registry classifies them. That
reuse is the point: a hook whose command reads a credential store, or an
``env`` entry holding a literal token, is caught by the detectors that already
recognize those shapes — no parallel detection logic.

Rules from this module are **advisory**: they name a setting, not an entry in a
list GrantGuard can rebuild, so removing one is an edit to the user's
configuration semantics rather than the pruning of an accumulated grant. They
are reported for review and deliberately excluded from bulk removal.
"""

# Rule-text prefixes this module emits. Removal paths use these to recognize an
# advisory rule; keeping the list next to the emitters stops the two drifting.
_ADVISORY_PREFIXES = (
    "defaultMode = ",
    "additionalDirectory: ",
    "apiKeyHelper: ",
    "env: ",
    "hook ",
)

# Permission modes, and whether the mode removes the prompt boundary entirely.
# `plan` and `default` keep the prompt, so they are not standing grants.
_ELEVATED_MODES = frozenset({"bypassPermissions", "acceptEdits"})


def is_advisory_rule(text: str) -> bool:
    """True if ``text`` names a settings key rather than an allow-list entry.

    Advisory rules are surfaced for review and never removed by a bulk fix:
    they cannot be rebuilt out of an array the way an allow entry can, and
    silently dropping one would change what the agent does, not just what it
    is permitted to do.
    """
    return isinstance(text, str) and text.startswith(_ADVISORY_PREFIXES)


def _hook_rules(hooks) -> list[str]:
    """Flatten ``hooks`` into one rule per configured command.

    Shape: ``{event: [{matcher, hooks: [{type, command}]}]}``. Every level is
    user-authored, so each is type-checked rather than assumed; a malformed
    block yields no rules instead of raising mid-audit.
    """
    if not isinstance(hooks, dict):
        return []
    rules = []
    for event, entries in hooks.items():
        if not isinstance(event, str) or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            scope = f"[{matcher}]" if isinstance(matcher, str) and matcher else "[*]"
            for hook in entry.get("hooks") or []:
                if not isinstance(hook, dict):
                    continue
                command = hook.get("command")
                if isinstance(command, str) and command.strip():
                    rules.append(f"hook {event}{scope}: {command.strip()}")
    return rules


def _env_rules(env) -> list[str]:
    """Flatten ``env`` into ``env: NAME=value`` rules.

    The raw value is carried in the rule text so the secret detectors can see
    it; every display path renders the masked form, exactly as it does for a
    credential pasted into an allow rule.
    """
    if not isinstance(env, dict):
        return []
    return [f"env: {name}={value}"
            for name, value in env.items()
            if isinstance(name, str) and isinstance(value, str)]


def policy_rules(data) -> list[str]:
    """Flatten the standing-power keys of one Claude settings object.

    Returns rule strings in the shared vocabulary; classification is the
    detector registry's job, not this module's.
    """
    if not isinstance(data, dict):
        return []
    rules: list[str] = []

    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        mode = permissions.get("defaultMode")
        if isinstance(mode, str) and mode in _ELEVATED_MODES:
            rules.append(f"defaultMode = {mode}")
        directories = permissions.get("additionalDirectories")
        if isinstance(directories, list):
            rules.extend(f"additionalDirectory: {d}"
                         for d in directories if isinstance(d, str))

    helper = data.get("apiKeyHelper")
    if isinstance(helper, str) and helper.strip():
        rules.append(f"apiKeyHelper: {helper.strip()}")

    rules.extend(_env_rules(data.get("env")))
    rules.extend(_hook_rules(data.get("hooks")))
    return rules
