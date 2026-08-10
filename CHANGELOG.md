# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Combined-exposure analysis.** Every check until now judged one rule at a
  time, which cannot answer what an agent adds up to. GrantGuard now folds an
  agent's grants into one capability profile and reports when it can reach
  private data *and* send data off the machine — the pairing that turns text
  somebody else wrote into your credentials leaving the box. Each capability
  tracks the individual grants providing it, so denying one command does not
  clear a capability other grants still supply; a capability closes only when
  every enabler present is denied. `permissions.deny` is now read for this
  subtraction, and is still never classified, flagged, or removed. Agents whose
  scope layering is established are folded into one profile; others are
  reported per file rather than guessing at a merge. New
  `grantguard/core/capability.py`.
- **MCP servers are audited.** An MCP server is a capability the agent holds on
  every run, and its credentials sit in plain text in files that are often
  committed. GrantGuard now discovers them from a project `.mcp.json` and from
  `~/.claude.json` (top level and per project), including the standing
  enable/disable trust lists, and scans each definition's `env`, `args`,
  `headers`, and `url` — query strings and userinfo included. New secret
  patterns cover URL-embedded credentials and JWTs. Detection keys on the shape
  of the value, never the name of the key holding it, so `"${MY_KEY}"` and
  omitted values stay quiet. New `grantguard/core/mcp.py`.
- **Claude settings outside `permissions.allow` are audited.** `defaultMode`
  (`bypassPermissions` / `acceptEdits`), `hooks`, `apiKeyHelper`, `env`, and
  `permissions.additionalDirectories` grant standing power that no allow rule
  mentions, and were previously unread. They flow through the existing
  detectors, so a hook that reads a credential store or an `env` entry holding
  a literal token is caught by the patterns that already recognize those
  shapes. New `grantguard/core/claudepolicy.py`.
- New `INTERCEPT` risk category for settings that reroute the agent's traffic
  or move data off-box unprompted (`ANTHROPIC_BASE_URL`, proxy and
  `NODE_OPTIONS` overrides, and hooks that reach a non-loopback host).

### Changed
- Findings that name a *setting* rather than a list entry are reported in their
  own "review by hand" section and are excluded from bulk removal: deleting a
  hook or an `env` entry changes what the agent does, unlike pruning an
  accumulated allow rule, which only makes it ask again. `audit --fix` leaves
  them untouched.
- `audit` exits non-zero when there are review or combined-exposure findings,
  not only flagged rules — a check that reports something must not tell a CI
  pipeline the machine is clean.

### Added
- Three more agents added to the multi-agent audit: **GitHub Copilot** (CLI
  `~/.copilot/permissions-config.json` saved tool approvals — editable — plus
  read-only `settings.json` allowed URLs, `config.json` trusted folders, MCP
  servers, and VS Code agent-mode `chat.tools.*` auto-approve keys),
  **Windsurf** (Cascade `autoExecutionPolicy` / command allowlist and MCP
  servers, read-only), and **OpenClaw** (JSON5 `openclaw.json` exec/elevated/
  channel-admission/gateway/plugin grants, read-only; strict-JSON
  `exec-approvals.json` allowlist, editable). AUTONOMY detectors extended for
  each (`chat.tools.global.autoApprove`, Windsurf `turbo`, OpenClaw
  `exec.security = full` / open `dmPolicy` / `gateway.auth.mode = none`).
- Multi-agent support: the default audit now also inspects the standing-permission
  surfaces of six additional AI coding agents when present — OpenAI Codex
  (`~/.codex/config.toml`, execpolicy `rules/*.rules`), Cursor (CLI
  `cli-config.json` / `cli.json`, IDE `permissions.json`), OpenCode
  (`opencode.json[c]` user/project/managed `permission` blocks), Google
  Antigravity (`~/.gemini/config/` grants, policies, MCP registry), Pi
  (project-trust store and settings grants), and Hermes Agent (`config.yaml`
  allowlist/approvals, `.env` policy keys — names only, never secret values).
  New `grantguard/core/agents/` package; sources are editable only where a
  rebuild-write is provably safe (strict JSON), read-only otherwise.
- New risk category **AUTONOMY** (🤖 "Disables approval/review — unrestricted
  autonomy") for grants that turn off human review entirely — e.g. Codex
  `approval_policy = never` / `sandbox_mode = danger-full-access`, Hermes
  `approvals.mode: off` / YOLO env, Cursor `approvalMode: unrestricted`,
  OpenCode blanket `permission = allow`, Pi `defaultProjectTrust = always`,
  Antigravity eager auto-execution. Flagged **remove** under both tolerances.
- Dependency-free minimal TOML and YAML readers (`core/tomlread.py`,
  `core/yamlread.py`) so agent configs parse on Python 3.10 with no
  third-party packages; both degrade safely (skip, never guess) on
  out-of-subset syntax.

## [0.1.0] - 2026-07-07

Initial release.

### Added
- Classification engine that scans a Claude Code permission allowlist and sorts
  every `allow` rule into **remove** (inline credentials, OS credential-store
  reads, destructive wildcards, unprompted `git push`), **review** (overly broad
  wildcards), or **keep** (scoped / read-only).
- Multi-source auditing: reads the whole precedence chain — user
  (`~/.claude/settings.json`, `settings.local.json`), the current project's
  `.claude` settings, and the read-only managed/enterprise file.
- Local web UI (stdlib `http.server`, no dependencies): a Summary overview with
  a macOS-style breakdown, per-source navigation, and review-then-remove flow.
  Removals happen only on explicit confirmation, written in place (no backup —
  re-approving a removed permission in Claude Code restores it).
- CLI with dry-run by default, `--apply`, `--scan` (opt-in machine sweep),
  `--project`, explicit file/dir arguments, `--keep-overbroad`, and `--show-safe`.
  Exit code `1` when flagged rules are found (handy for CI).
- Cross-platform: macOS, Linux, and Windows (detectors and paths for each).
- Secret redaction in all output.
- Installers for macOS/Linux (`install.sh`) and Windows (`install.ps1`).

### Security
- The local UI server accepts only loopback `Host` values and same-origin
  `Origin`, resisting DNS-rebinding and CSRF against the write endpoint, and
  caps request body size.

[Unreleased]: https://github.com/VantaInc/grantguard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/VantaInc/grantguard/releases/tag/v0.1.0
