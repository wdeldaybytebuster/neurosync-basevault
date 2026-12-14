# Changelog

All notable changes to NeuroSync BaseVault are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The package version is `3.1.0`; `v3.1.0-beta.1` is the public Beta release label
for the same code. The encrypted vault schema remains `v2`.

## [Unreleased]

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

[Unreleased]: https://github.com/wdeldaybytebuster/neurosync-basevault/compare/v3.1.0-beta.1...HEAD
[3.1.0-beta.1]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.1
[3.1.0]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0
