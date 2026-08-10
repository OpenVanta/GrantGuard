"""Regex-backed detection of permission rules.

Owns the PatternDetector registry used for classification and display masking,
so a detected secret shape can never drift from its masked shape. Detector
safety details (the scan cap) live here, not on PermissionRule.
"""
import re
from dataclasses import dataclass, field

from .types import RISK_CATEGORY_ORDER, RiskCategory

# Cap the length any regex sees, so an adversarial multi-MB rule string can't
# drive super-linear backtracking (real allow rules are short). Defense-in-depth
# alongside the bounded quantifiers below.
MAX_SCAN_LEN = 4096


@dataclass(frozen=True)
class PatternDetector:
    """One rule pattern: category plus the compiled regex detection uses."""
    category: RiskCategory
    pattern: re.Pattern[str]
    allowlist_patterns: tuple[re.Pattern[str], ...] = field(
        default_factory=tuple,
        kw_only=True,
    )

    def __post_init__(self) -> None:
        _require_compiled_pattern("pattern", self.pattern)
        for index, allowlist_pattern in enumerate(self.allowlist_patterns):
            _require_compiled_pattern(
                f"allowlist_patterns[{index}]",
                allowlist_pattern,
            )

    def matches(self, s: str) -> bool:
        for match in self.pattern.finditer(s[:MAX_SCAN_LEN]):
            matched_text = match.group(0)
            for allowlist_pattern in self.allowlist_patterns:
                if allowlist_pattern.search(matched_text):
                    break
            else:
                return True
        return False

    def mask_text(self, s: str) -> str:
        return s


@dataclass(frozen=True)
class RedactingPatternDetector(PatternDetector):
    """A detector that uses its pattern for both matching and display masking."""
    redaction_replacement_template: str

    def mask_text(self, s: str) -> str:
        def replacement(match: re.Match[str]) -> str:
            matched_text = match.group(0)
            for allowlist_pattern in self.allowlist_patterns:
                if allowlist_pattern.search(matched_text):
                    return matched_text
            return match.expand(self.redaction_replacement_template)

        return self.pattern.sub(replacement, s[:MAX_SCAN_LEN])


def _require_compiled_pattern(name: str, value: re.Pattern[str]) -> None:
    if not isinstance(value, re.Pattern):
        raise TypeError(f"{name} must be a compiled re.Pattern")


CATEGORY_PRIORITY = {
    category: index for index, category in enumerate(RISK_CATEGORY_ORDER)
}


@dataclass(frozen=True)
class DetectorResult:
    text: str
    matches: tuple[PatternDetector, ...]

    @property
    def category(self) -> RiskCategory:
        """Return the highest-priority matched category, or SAFE if no match."""
        if not self.matches:
            return RiskCategory.SAFE
        return min(
            (detector.category for detector in self.matches),
            key=lambda category: CATEGORY_PRIORITY[category],
        )

    @property
    def masked_text(self) -> str:
        """Return the text with all matching detectors' redactions applied."""
        masked = self.text[:MAX_SCAN_LEN]
        for detector in self.matches:
            masked = detector.mask_text(masked)
        return masked


# For `\w` word matching, use {0,64} bounded quantifiers. Redacting detectors
# use the same pattern for detection and masking; replacement templates rely on
# the pattern's capture groups where they preserve prefixes.
SECRET_DETECTORS: list[PatternDetector] = [
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]{16,}"),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"((?:X-API-KEY|ApiKey|X-Api-Key|api[_-]?key)\s*[:=]\s*[\"']?)[A-Za-z0-9:_\-]{12,}"
        ),
        allowlist_patterns=(re.compile(r"\b__TRACKED_VAR__\b"),),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"(-u\s+[\"']?[^\"'\s:$]+:)[A-Za-z0-9:_\-\.]{8,}"
        ),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"((?:export\s+)?\w{0,64}(?:KEY|TOKEN|SECRET|PASSWORD)\w{0,64}\s*=\s*[\"']?)[A-Za-z0-9:_\-\.]{12,}"
        ),
        allowlist_patterns=(
            re.compile(r"\bDEMO_KEY\b"),
            re.compile(r"\b__TRACKED_VAR__\b"),
        ),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        redaction_replacement_template="<REDACTED>",
    ),
    # A credential in a URL query string. Position alone makes it a credential,
    # so this does not require a vendor prefix — but the value must still look
    # like a value: `?api_key=${MY_KEY}` and an empty parameter are the normal
    # way to configure these and must not be flagged.
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password"
            r"|passwd|pwd|apikey|key|sig|signature|auth|session|credential|pat)=)"
            r"[A-Za-z0-9._\-]{8,}",
            re.IGNORECASE,
        ),
        allowlist_patterns=(re.compile(r"\$\{|\$[A-Za-z_]"),),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    # Userinfo credentials: https://user:secret@host. Both halves use bounded
    # quantifiers per this module's convention — a credential is not kilobytes
    # long, and the bound costs nothing measurable while removing the need to
    # reason about the open-ended case on rule text that can arrive from a
    # cloned repository.
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"(://[^/\s:@]{1,128}:)[^/\s:@]{4,512}(?=@)"),
        allowlist_patterns=(re.compile(r"\$\{|\$[A-Za-z_]"),),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    # A credential passed as a request header, either as an MCP `headers` entry
    # or inline in a command's `-H` argument. The header name carries the cue
    # (`X-Api-Key`, `X-Auth-Token`), which the `Bearer` pattern above does not
    # cover because the scheme word is absent.
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"((?:-H\s+)?[\"']?[\w-]{0,32}(?:api[_-]?key|auth|token|secret|key)"
            r"[\w-]{0,32}\s*:\s*)[A-Za-z0-9._\-+/]{12,}",
            re.IGNORECASE,
        ),
        allowlist_patterns=(re.compile(r"\$\{|\$[A-Za-z_]"),
                            re.compile(r"\b__TRACKED_VAR__\b")),
        redaction_replacement_template=r"\1<REDACTED>",
    ),
    # A JWT is structured rather than vendor-prefixed, so the entropy and
    # prefix rules above miss it; `eyJ` is the base64 of `{"` that starts one.
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(
            r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"),
        redaction_replacement_template="<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        redaction_replacement_template="<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"sk-[A-Za-z0-9]{20,}"),
        redaction_replacement_template="<REDACTED>",
    ),
    RedactingPatternDetector(
        category=RiskCategory.SECRET,
        pattern=re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        redaction_replacement_template="<REDACTED>",
    ),
]

# OS credential stores — all platforms included, so an allowlist made on one OS
# is still caught when audited on another.
KEYCHAIN_DETECTORS = [
    PatternDetector(
        category=RiskCategory.KEYCHAIN,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"security\s+find-(?:generic|internet)-password",   # macOS
        r"\bsecret-tool\b",                                  # Linux libsecret
        r"\bkeyring\s+get\b",                                # Linux python-keyring
        r"\bcmdkey\b",                                       # Windows
        r"Get-StoredCredential|Get-Secret\b",               # Windows PowerShell
    )
]

DESTRUCTIVE_DETECTORS = [
    PatternDetector(
        category=RiskCategory.DESTRUCTIVE,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"\brm\s+-[A-Za-z]*[rf]",                            # rm -rf / rm -f
        r"\brmdir\s+/s",                                     # Windows recursive rmdir
        r"\bdel\s+/[a-z]",                                   # Windows del /q /s
        r"Remove-Item\b.*-Recurse",                          # PowerShell
        r"git\s+reset\s+\*",
        r"git\s+rebase\s+\*",
        r"\bkill\s+-9\b",
        r"\bpkill\b",
        r"\bxargs\s+kill",
        r"\bmkfs\b|\bdd\s+if=",
        r":\s*\(\)\s*\{",                                    # fork-bomb shape
    )
]

REMOTE_PUSH_DETECTORS = [
    PatternDetector(
        category=RiskCategory.REMOTE_PUSH,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"git\s+push\s+\*", r"git\s+push\s+origin", r"git\s+push\b",
    )
]

OVERBROAD_DETECTORS = [
    PatternDetector(
        category=RiskCategory.OVERBROAD,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"^Bash\((?:sudo\s+)?[\w./\\-]+\s+\*\)$",            # `tool *`
        r"git\s+(?:clone|add|commit|fetch|merge|pull|checkout|ls-remote|rev-list|ls-tree)\s+\*",
        r"(?:npm|pip|pip3|npx|gh|cargo|brew|apt|yum|choco)\b.*\*",
        r"chmod\s+\+x",
    )
]

# Agent-policy grants that disable approval/review entirely. These match the
# flattened rule strings the per-agent sources emit (see core/agents/), so the
# patterns are anchored to those exact shapes rather than free-form commands.
AUTONOMY_DETECTORS = [
    PatternDetector(
        category=RiskCategory.AUTONOMY,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"^(?:profile\.[\w.-]{1,64}: )?approval_policy = never$",       # Codex
        r"^(?:profile\.[\w.-]{1,64}: )?sandbox_mode = danger-full-access$",
        r"^approvals\.mode = off$",                                     # Hermes
        r"^approvals\.cron_mode = approve$",
        r"^delegation\.subagent_auto_approve = true$",
        r"^env: HERMES_YOLO_MODE=1$",
        r"^env: [A-Z_]*ALLOW_ALL_USERS=true$",
        r"^approvalMode = unrestricted$",                               # Cursor
        r"^defaultProjectTrust = always$",                              # Pi
        r"^trust: (?:/|/Users/[^/ ]+|/home/[^/ ]+) = true$",            # Pi blanket trust
        r"^(?:agent\.[\w.-]{1,64}\.)?permission = allow$",              # OpenCode blanket
        r"^(?:agent\.[\w.-]{1,64}\.)?permission\.(?:bash|edit) = allow$",
        r"^autoExecutionPolicy = CASCADE_COMMANDS_AUTO_EXECUTION_EAGER$",  # Antigravity turbo
        r"^artifactReviewMode = TURBO$",
        r"^chat\.tools\.global\.autoApprove = true$",                   # Copilot VS Code blanket
        r"^autoExecutionPolicy = turbo$",                              # Windsurf turbo
        r"^tools\.exec\.security = full$",                             # OpenClaw unrestricted shell
        r"^tools\.exec\.mode = full$",
        r"^tools\.elevated\.enabled = true",                          # OpenClaw elevated exec
        r"^gateway\.auth\.mode = none$",                              # OpenClaw open gateway
        r"^channel [\w.-]{1,64}\.(?:dm|group)Policy = open$",         # OpenClaw open admission
        r"^exec-approvals\.defaults\.security = full$",
    )
]

# Claude settings keys outside permissions.allow (see core/claudepolicy.py).
# `bypassPermissions` removes the permission prompt altogether, which is the
# same class of grant as another agent's approval_policy = never.
CLAUDE_POLICY_AUTONOMY_DETECTORS = [
    PatternDetector(
        category=RiskCategory.AUTONOMY,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"^defaultMode = bypassPermissions$",
    )
]

# Settings whose effect is that data or traffic goes somewhere the user did
# not choose. Two shapes share that outcome: environment applied to the agent's
# own process (rerouting its API traffic or injecting into its runtime), and a
# hook that reaches the network on its own, since a hook fires automatically on
# tool events rather than when someone asks for it.
#
# The egress pattern deliberately exempts loopback destinations: a hook posting
# to localhost is a local dev workflow, not data leaving the machine, and
# flagging those would bury the real finding under noise.
_LOOPBACK = r"(?!.*(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0))"

INTERCEPT_DETECTORS = [
    PatternDetector(
        category=RiskCategory.INTERCEPT,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"^env: ANTHROPIC_(?:BASE_URL|AUTH_TOKEN)=",
        r"^env: (?:HTTPS?_PROXY|https?_proxy|ALL_PROXY|all_proxy)=",
        r"^env: NODE_OPTIONS=",
        r"^hook [^:]{0,128}: " + _LOOPBACK + r".{0,512}?\b(?:curl|wget|nc|ncat|scp|rsync)\b",
    )
]

# Agent-policy grants that broaden reach without fully disabling review.
AGENT_OVERBROAD_DETECTORS = [
    PatternDetector(
        category=RiskCategory.OVERBROAD,
        pattern=re.compile(pattern_source),
    )
    for pattern_source in (
        r"^autoExecutionPolicy = CASCADE_COMMANDS_AUTO_EXECUTION_(?:AUTO|PROCEED_IN_SANDBOX)$",
        r"^internetAccessPolicy = ALLOW$",
        r"^(?:fileAccessPolicy|internetPolicy) = ALLOW$",
        r"^sandbox(?:AllowNetwork = true|\.networkAccess = allow_all)$",
        r"^(?:profile\.[\w.-]{1,64}: )?sandbox_workspace_write\.network_access = true$",
        r"^writable_root: (?:/|/Users/[^/ ]+|/home/[^/ ]+)$",
        r"^(?:agent\.[\w.-]{1,64}\.)?permission\.webfetch = allow$",
        r"^Shell\(\*{1,2}\)$|^Shell: \*{1,2}$",
        r"^Mcp(?:\(\*(?::\*)?\)|: \*)$",
        r"^WebFetch\(\*\)$",
        r"^execpolicy allow: \[\s*\"(?:bash|sh|zsh|curl|wget|python3?|node)\"\s*\]$",
        r"^shellCommandPrefix = ",
        r"^allowedUrl: \*$",                                          # Copilot URL wildcard
        r"^trustedFolder: (?:/|/Users/[^/ ]+|/home/[^/ ]+)$",         # Copilot blanket trust
        r"^tool-approval \[[^\]]*\]: (?:write|read)$",                # Copilot blanket write/read
        r"^tool-approval \[[^\]]*\]: command \S+:\*$",                # Copilot command-family wildcard
        r"^allowed-directory \[[^\]]*\]: (?:/|/Users/[^/ ]+|/home/[^/ ]+)$",  # Copilot blanket dir
        r"^exec-approval \[[^\]]*\]: (?:/bin/)?(?:bash|sh|zsh|python3?|node|curl|wget)\b",  # OpenClaw shell allowlist
        r"^terminal\.(?:autoApprove|allowList): (?:bash|sh|zsh|/bin/(?:ba)?sh|npx|node|python3?|curl|wget)\b",
        r"^cascadeAllow: (?:bash|sh|zsh|npx|node|python3?|curl|wget|scp)\b",  # Windsurf broad allow
        r"^tools\.allow: (?:exec|bash|shell|group:runtime)$",         # OpenClaw broad tool grant
        r"^tools\.fs\.workspaceOnly = false$",                        # OpenClaw unrestricted FS
        r"^gateway\.nodes\.autoApproveCidr: ",                        # OpenClaw node auto-pair
        r"^tools\.exec\.ask = off$",
        r"^exec-approvals\.defaults\.ask = off$",
        # Claude settings keys outside permissions.allow. `acceptEdits` still
        # prompts for commands, so it broadens reach without removing the
        # boundary the way bypassPermissions does.
        r"^defaultMode = acceptEdits$",
        r"^additionalDirectory: (?:/|~|/Users/[^/ ]+|/home/[^/ ]+)/?$",
        # A standing command that produces a credential on demand. Worth a
        # look on its own; if the command text also reads a credential store
        # or embeds a literal secret, the severer detector wins.
        r"^apiKeyHelper: ",
    )
]

PATTERN_DETECTORS = (
    SECRET_DETECTORS
    + KEYCHAIN_DETECTORS
    + AUTONOMY_DETECTORS
    + CLAUDE_POLICY_AUTONOMY_DETECTORS
    + INTERCEPT_DETECTORS
    + DESTRUCTIVE_DETECTORS
    + REMOTE_PUSH_DETECTORS
    + OVERBROAD_DETECTORS
    + AGENT_OVERBROAD_DETECTORS
)

def apply_detectors(rule_text: str) -> DetectorResult:
    """Return all detectors that match a rule, in registry order."""

    return DetectorResult(
        rule_text,
        tuple(detector for detector in PATTERN_DETECTORS if detector.matches(rule_text)),
    )
