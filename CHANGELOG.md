# Changelog

All notable changes to NeuroSync BaseVault are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The package version is `3.1.0`; `v3.1.0-beta.2` is the current public Beta release label
for the same code. The encrypted vault schema remains `v2`.

## [Unreleased]

## [3.1.0-beta.2] - 2026-12-14

### Added

- Multi-secret outbound body and form template injection on `/mcp-api/use` (`bodyTemplate` + `secrets`) and MCP `use_secret_http` (`body_template` + `secrets`):
  - Supports `application/x-www-form-urlencoded` and `application/json` (valid JSON templates with placeholders inside quoted strings), body-only injection without `secret_name`, and combined header + body injection.
  - Enforces single-pass placeholder substitution (preventing double-expansion), strict `Content-Type` validation, duplicate header rejection, `encodeURIComponent` form encoding, pre- and post-substitution `JSON.parse()` verification, and up to 16 secrets / 64 KiB rendered bodies.
  - Atomically authorizes every referenced secret's project scope and destination origin before decrypting or connecting; zero network I/O or usage mutations occur if any secret fails.
  - Redacts raw, `encodeURIComponent`, form-encoded (`+`), and JSON-escaped variants of every injected secret across upstream responses and errors, zeros request payload buffers after settlement, and records one metadata-only `mcp_use` / `mcp_use_failed` audit entry listing secret names without values.

### Changed

- Browser connect UI defaults to `Secrets connect <harness>` (hidden TTY prompt, keeping tokens out of shell history and command lines) with an explicit opt-in toggle for `--token`.
- `Secrets connect --print` always outputs `<PASTE_YOUR_SVA_TOKEN_HERE>` unless `--with-token` is explicitly passed.
- Project-scope harness configs (`.mcp.json`, `.cursor/`, `.codex/`, `.qwen/`, `.zed/`, `opencode.json`) are excluded in `.gitignore`, and `Secrets connect --scope project` automatically records newly written files in `.git/info/exclude` when inside a Git repository.

### Security

- Safe `stop` PID identity verification (Linux `/proc/<pid>/cmdline`, zombie detection, and clean discovery vs. lock reconciliation) plus retry/live-PID checks before `Secrets` removes a discovery file on slow probes.
- Exclusive `daemon.lock` guard held across the entire `Secrets restore` validate-and-replace sequence, plus native macOS `open` browser launch support.
- Serialized credential rotations via explicit mutex and master-key generation checks, plus monotonic lock-generation checks across in-flight `unlock`, `verifyCredential`, and `/api/step-up` awaits.
- Atomic in-memory rollback across secret, project, and agent mutations if `vault.json` persistence fails, and usage entry cleanup in `deleteSecret()`.
- Aligned scrypt KDF verification ceiling (`N <= 65536`, 128 MiB bounded `maxmem`) with default vault creation parameters.
- Strict `0600` permission enforcement (zero group/other permission bits) when reading `--token-file`, and `SECRETS_AGENT_TOKEN` stripping from unrelated child spawns.
- Cross-browser secret preview masking, key-code show/hide toggles, best-effort focused clipboard clearing on lock, and cross-tab lock synchronization via `BroadcastChannel`.

## [3.1.0-beta.1] - 2026-12-14

### Added

- Sovereign Obsidian 3-pane cockpit: scopes and agents on the left, secrets in
  the center, cryptographic posture and live audit on the right. Pane state
  persists in `localStorage`, and both panes collapse into drawers on narrow
  screens.
- Support for 13 harnesses: OpenCode, Claude Code, Cursor, Antigravity (`agy`),
  Windsurf, Cline, Roo Code, Codex CLI, Freebuff, Qwen Code, VS Code / Copilot
  (`copilot`), Zed, and generic MCP clients.
- Installer support for 8 skill directories: `~/.agents/skills` plus OpenCode,
  Claude, Gemini, Qwen, Copilot, Codex, and Cursor when their config directories
  exist.
- CLI helpers: `BaseVault doctor`, `Secrets stop`, `Secrets audit`, and
  `BaseVault --no-browser`.
- MCP tool `annotations` for marketplace clients: titles, read-only, destructive,
  idempotent, and open-world hints for all five tools.
- Clean `resources/list` and `prompts/list` responses that return empty lists.
- Marketplace manifests: `glama.json`, `gemini-extension.json`, and
  `.cursor-plugin/plugin.json`.
- Self-install guide for Cline and autonomous agents in `llms-install.md`.
- Community health files: code of conduct, support guide, pull request template,
  Beta feedback issue form, roadmap, changelog, and funding page.
- Automated community triage for new issues, pull requests, and discussions.
- Vector brand assets: `docs/assets/basevault-icon.svg` and
  `docs/assets/social-preview.svg`.

### Changed

- README header now carries CI, Beta, license, Node.js, and zero-dependency
  badges, plus links to funding, roadmap, changelog, and agent self-install.
- `initialize` now advertises `tools`, `resources`, and `prompts` capabilities and
  states the zero-plaintext workflow before the detailed instructions.

### Security

- Encrypted vault schema stays `v2`: AES-256-GCM values, authenticated metadata,
  and a metadata MAC verified on unlock.
- No MCP tool returns a secret value, and no argument can request one.

## [3.1.0] - 2026-12-14

### Added

- Initial public Core release: loopback daemon, 3-pane web UI, stdio MCP server,
  `BaseVault` / `Secrets` CLI, atomic installer, and portable agent skill.
- Passphrase and 256-bit key-code unlock, per-agent scoped tokens, exact-origin
  allowlists, and encrypted backups.

[Unreleased]: https://github.com/wdeldaybytebuster/neurosync-basevault/compare/v3.1.0-beta.2...HEAD
[3.1.0-beta.2]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.2
[3.1.0-beta.1]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.1
[3.1.0]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0
