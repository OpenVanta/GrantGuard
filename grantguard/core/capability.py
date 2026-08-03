"""What an agent can do once you add its grants together.

Every other part of this audit judges one rule at a time, which is the right
way to answer "should this entry exist?" but cannot answer "what does this
agent add up to?" Those are different questions, and the second one is where
the dangerous configurations live.

The shape that matters: an agent that can reach private data, can be steered by
content it did not author, and can send data outward is exposed in a way that
none of those three grants is on its own. Reading a credential store is
unremarkable. Running ``curl`` is unremarkable. Holding both, on an agent that
also ingests text from a repository or the web, is the arrangement that turns
someone else's text into your credentials leaving the machine.

Two rules keep this honest, and both are load-bearing:

**A denial removes an enabler, not a capability.** ``deny: Bash(curl:*)`` does
not mean data cannot leave — ``wget``, ``git push``, a remote server, and a
web-fetch grant are all still there. So each capability tracks the *named
enablers* that provide it, and it stays live until every present enabler is
denied. A detector that a single narrow denial could switch off would report a
clean result on a machine that is not clean, which is worse than not reporting
at all.

**Ingesting untrusted content is assumed, not proven.** A coding agent reads
the repository it works in; any repository that takes contributions or vendors
dependencies contains text somebody else wrote. Requiring positive evidence
would mean this almost never fires. So that capability starts present, and an
explicit web-fetch or remote-server grant raises the finding's severity rather
than establishing it.
"""
import re
from dataclasses import dataclass, field
from enum import Enum

from .detectors import MAX_SCAN_LEN


class Capability(Enum):
    """A class of power, each provided by one or more named enablers."""
    PRIVATE_DATA = "PRIVATE_DATA"
    UNTRUSTED_INPUT = "UNTRUSTED_INPUT"
    EGRESS = "EGRESS"
    UNGATED = "UNGATED"


CAPABILITY_LABEL = {
    Capability.PRIVATE_DATA: "can reach private data",
    Capability.UNTRUSTED_INPUT: "can ingest content it did not author",
    Capability.EGRESS: "can send data off this machine",
    Capability.UNGATED: "acts without asking",
}

# The baseline enabler for untrusted input: the agent reads the project it is
# pointed at. Named so it appears in output like any other enabler, and so a
# reader can see exactly why the capability is considered present.
REPOSITORY_CONTENT = "repository content"


@dataclass(frozen=True)
class Enabler:
    """One concrete way a capability is provided."""
    name: str
    capability: Capability
    pattern: re.Pattern
    # Literal substrings that disqualify a match. Plain membership tests rather
    # than a negative lookahead: a lookahead containing `.*` is re-evaluated at
    # every start position, which is quadratic on long rule text, and rule text
    # can come from a file that arrived with a checkout.
    unless: tuple = field(default=(), kw_only=True)

    def matches(self, text: str) -> bool:
        if any(token in text for token in self.unless):
            return False
        return bool(self.pattern.search(text))


def _e(name, capability, source, flags=0, unless=()):
    return Enabler(name, capability, re.compile(source, flags), unless=unless)


_D, _U, _E, _G = (Capability.PRIVATE_DATA, Capability.UNTRUSTED_INPUT,
                  Capability.EGRESS, Capability.UNGATED)

# Destinations that never leave the machine, so a command aimed at one of them
# is not a way out.
LOOPBACK_TOKENS = ("localhost", "127.0.0.1", "[::1]")


def _per_command(capability, sources, unless=()):
    """One enabler per command, never one enabler covering a family.

    Granularity is the whole point. If ``curl`` and ``wget`` shared an enabler,
    denying either would mark that enabler denied and the capability would read
    as closed while the other command was still granted — the precise failure
    this module exists to avoid, one level further down.
    """
    return tuple(_e(name, capability, pattern, unless=unless)
                 for name, pattern in sources.items())


_EGRESS_COMMANDS = {name: rf"\b{name}\b" for name in
                    ("curl", "wget", "nc", "ncat", "scp", "rsync", "ftp")}

_CREDENTIAL_STORE_COMMANDS = {
    "security find-generic-password": r"security\s+find-(?:generic|internet)-password",
    "secret-tool": r"\bsecret-tool\b",
    "keyring": r"\bkeyring\s+get\b",
    "cmdkey": r"\bcmdkey\b",
    "PowerShell credential read": r"Get-StoredCredential|Get-Secret\b",
}

ENABLERS: tuple[Enabler, ...] = (
    # Reaching private data.
    _e("unrestricted shell", _D, r"^Bash\(\*{1,2}\)$|^Bash$|^Shell\(\*{1,2}\)$|^Shell: \*{1,2}$"),
    *_per_command(_D, _CREDENTIAL_STORE_COMMANDS),
    _e("home directory", _D,
       r"^(?:Read|Edit|Write)\((?:~|/Users/[^/)]+|/home/[^/)]+)/?\*{0,2}\)$"
       r"|^additionalDirectory: (?:/|~|/Users/[^/ ]+|/home/[^/ ]+)/?$"),
    _e("unscoped file read", _D, r"^(?:Read|Edit|Write)\(\*{1,2}\)$|^Read\(/\*{1,2}\)$"),
    _e("local data server", _D,
       r"^mcp server [^:]{0,128}: .{0,256}?"
       r"(?:server-filesystem|filesystem-server|postgres|sqlite|mysql|mongodb"
       r"|server-git\b|obsidian|notion)", re.IGNORECASE),
    _e("credential file read", _D,
       r"\b(?:cat|less|head|tail)\b[^)]{0,128}?"
       r"(?:\.env\b|\.aws/credentials|\.ssh/id_|\.netrc|credentials\.json)",
       re.IGNORECASE),

    # Ingesting content the user did not author.
    _e("web fetch", _U, r"^WebFetch\(\*?\)$|^WebFetch\b|^(?:.*\b)?permission\.webfetch = allow$"),
    _e("remote server", _U, r"^mcp server [^:]{0,128}: https?://",
       unless=LOOPBACK_TOKENS),

    # A grant of the whole shell provides every command at once, including
    # every egress command below. Without this, the single most dangerous
    # grant a user can make would contribute nothing to the analysis.
    _e("unrestricted shell", _E, r"^Bash\(\*{1,2}\)$|^Bash$|^Shell\(\*{1,2}\)$|^Shell: \*{1,2}$"),
    # Sending data outward. One enabler per command; see _per_command.
    *_per_command(_E, _EGRESS_COMMANDS, unless=LOOPBACK_TOKENS),
    _e("git push", _E, r"git\s+push\b"),
    _e("web fetch", _E, r"^WebFetch\(\*?\)$|^WebFetch\b"),
    _e("remote server", _E, r"^mcp server [^:]{0,128}: https?://",
       unless=LOOPBACK_TOKENS),
    _e("outbound hook", _E,
       r"^hook [^:]{0,128}: .{0,512}?\b(?:curl|wget|nc|ncat|scp|rsync)\b",
       unless=LOOPBACK_TOKENS),

    # Acting without a person in the loop. These are the same settings the
    # per-rule detectors already classify; listed here so the combined view can
    # say why it escalated.
    _e("permission prompt disabled", _G,
       r"^defaultMode = bypassPermissions$|^approval_policy = never$"
       r"|^approvals\.mode = off$|^approvalMode = unrestricted$"
       r"|^(?:agent\.[\w.-]{1,64}\.)?permission = allow$"
       r"|^sandbox_mode = danger-full-access$|^tools\.exec\.security = full$"),
    _e("auto-execution enabled", _G,
       r"^autoExecutionPolicy = (?:turbo|CASCADE_COMMANDS_AUTO_EXECUTION_EAGER)$"
       r"|^chat\.tools\.global\.autoApprove = true$|^artifactReviewMode = TURBO$"),
)

# `bypassPermissions` does not merely skip prompts: with no permission check
# running, the allow and deny lists stop describing what the agent may do. A
# profile carrying it is treated as holding every capability, because reporting
# a tidy merged result for a machine in that state would be fiction.
BYPASS = re.compile(r"^defaultMode = bypassPermissions$")

# Agents whose scope layering and denial semantics are established well enough
# to fold several files into one effective profile. Everything else is reported
# per file: guessing that another agent merges the way this one does would
# produce a confident answer with nothing behind it.
MERGEABLE_AGENTS = frozenset({"Claude Code"})


def enablers_in(text: str) -> tuple[Enabler, ...]:
    """Every enabler a single rule string provides.

    Scanning is capped at the same length the detector registry uses: rule text
    can come from a file that arrived with a checkout, and an unbounded scan
    lets one oversized value stall an audit.
    """
    if not isinstance(text, str):
        return ()
    text = text[:MAX_SCAN_LEN]
    return tuple(e for e in ENABLERS if e.matches(text))


# A tool-call grant, e.g. `Bash(curl:*)` -> ("Bash", "curl:*").
_TOOL_CALL = re.compile(r"^(?P<tool>[A-Za-z][\w-]{0,63})\((?P<argument>.*)\)$", re.DOTALL)

# What remains of a denial's argument after its command, when the denial closes
# that command off entirely rather than for one target: `curl`, `curl:*`,
# `curl *`, `curl(*)`. Anything else names a specific target.
_UNQUALIFIED_REMAINDER = re.compile(r"^[\s:()*]*$")


def denial_closes(deny_text: str, enabler: Enabler) -> bool:
    """Whether a denial actually closes off the way ``enabler`` provides.

    A denial only subtracts an enabler when it is at least as broad as the
    grant. Two cases this rejects, both of which would otherwise report a clean
    machine that is not clean:

    ``deny: Bash(curl http://169.254.169.254/*)`` blocks curl against one
    address. Data can still leave by curl to anywhere else, so egress stays
    live.

    ``deny: WebFetch(domain:curl.se)`` merely contains the word. It denies
    reaching a website that happens to be named after the command, and says
    nothing about running it.
    """
    if not isinstance(deny_text, str):
        return False
    deny_text = deny_text[:MAX_SCAN_LEN]
    if not enabler.matches(deny_text):
        return False

    call = _TOOL_CALL.match(deny_text.strip())
    scope = call.group("argument") if call else deny_text
    match = enabler.pattern.search(scope)
    if match is None:
        # The command appears somewhere other than the position the denial
        # actually governs — a different tool's argument, for instance.
        return False
    remainder = scope[:match.start()] + scope[match.end():]
    return bool(_UNQUALIFIED_REMAINDER.match(remainder))


@dataclass(frozen=True)
class CapabilityProfile:
    """What one agent can do, and by what means, after denials are applied."""
    subject: str
    present: dict
    denied: dict
    bypassed: bool

    def live_enablers(self, capability: Capability) -> tuple[str, ...]:
        """Enabler names that still provide ``capability``."""
        if self.bypassed:
            return tuple(sorted(self.present.get(capability, set()))) or ("permission checks bypassed",)
        remaining = self.present.get(capability, set()) - self.denied.get(capability, set())
        return tuple(sorted(remaining))

    def has(self, capability: Capability) -> bool:
        return bool(self.live_enablers(capability))

    def live_capabilities(self) -> tuple[Capability, ...]:
        return tuple(c for c in Capability if self.has(c))


def build_profile(subject: str, allow_texts, deny_texts=()) -> CapabilityProfile:
    """Fold grants and denials into one profile.

    Denials subtract the enablers they actually name. A capability survives
    while any enabler still provides it.
    """
    present: dict = {}
    denied: dict = {}
    bypassed = False

    for text in allow_texts:
        if isinstance(text, str) and BYPASS.search(text):
            bypassed = True
        for enabler in enablers_in(text):
            present.setdefault(enabler.capability, set()).add(enabler.name)

    for text in deny_texts:
        for enabler in ENABLERS:
            if denial_closes(text, enabler):
                denied.setdefault(enabler.capability, set()).add(enabler.name)

    # A coding agent reads the project it is pointed at; see the module note.
    present.setdefault(Capability.UNTRUSTED_INPUT, set()).add(REPOSITORY_CONTENT)
    return CapabilityProfile(subject, present, denied, bypassed)


@dataclass(frozen=True)
class CombinedFinding:
    """A risk that exists because several grants are held at once."""
    subject: str
    capabilities: tuple
    enablers: dict
    severity: str        # "high" | "critical"
    bypassed: bool

    @property
    def summary(self) -> str:
        parts = ", ".join(CAPABILITY_LABEL[c] for c in self.capabilities)
        return f"{self.subject}: {parts}"

    def why(self) -> tuple[str, ...]:
        """One line per capability naming what provides it."""
        return tuple(
            f"{CAPABILITY_LABEL[c]} — via {', '.join(self.enablers[c])}"
            for c in self.capabilities if self.enablers.get(c))


def combined_finding(profile: CapabilityProfile) -> CombinedFinding | None:
    """The combined risk in one profile, or None if the pairing is not present.

    Reaching private data and being able to send data outward is the pairing
    that matters; untrusted input is present by default and raises severity
    rather than creating the finding.
    """
    if not (profile.has(Capability.PRIVATE_DATA) and profile.has(Capability.EGRESS)):
        return None
    capabilities = profile.live_capabilities()
    enablers = {c: profile.live_enablers(c) for c in capabilities}
    escalates = profile.bypassed or profile.has(Capability.UNGATED)
    return CombinedFinding(
        subject=profile.subject,
        capabilities=capabilities,
        enablers=enablers,
        severity="critical" if escalates else "high",
        bypassed=profile.bypassed,
    )


def _deny_texts(document) -> tuple:
    """Denials a document exposes, if it exposes any.

    Optional by design: a source that cannot express denials simply has none,
    and must not be treated as if its grants were unrestricted.
    """
    reader = getattr(document, "deny_rules", None)
    return tuple(reader()) if callable(reader) else ()


def analyze_report(report) -> tuple[CombinedFinding, ...]:
    """Combined findings across an audit report.

    Documents belonging to an agent with established layering are folded into
    one profile per agent; every other document is profiled on its own, so an
    unverified merge never invents a capability set nobody confirmed.
    """
    merged: dict = {}
    findings: list[CombinedFinding] = []

    for document_audit in report.document_audits:
        info = document_audit.document.info
        allow = [a.rule.text for a in document_audit.assessments]
        deny = _deny_texts(document_audit.document)
        if info.agent in MERGEABLE_AGENTS:
            bucket = merged.setdefault(info.agent, ([], []))
            bucket[0].extend(allow)
            bucket[1].extend(deny)
        else:
            finding = combined_finding(build_profile(
                f"{info.agent} · {info.label}", allow, deny))
            if finding:
                findings.append(finding)

    for agent, (allow, deny) in merged.items():
        finding = combined_finding(build_profile(agent, allow, deny))
        if finding:
            findings.append(finding)
    return tuple(findings)
