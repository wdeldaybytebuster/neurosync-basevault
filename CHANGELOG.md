# Changelog

All notable changes to NeuroSync BaseVault are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The package version is `3.1.0`; `v3.1.0-beta.3` is the current public Beta release label
for the same code. The encrypted vault schema remains `v2`.

## [Unreleased]

### Added

- **6th MCP tool `scaffold_secret` (`POST /mcp-api/scaffold`) & `Needs Secret` lifecycle:**
  - Agents can request missing project-scoped metadata-only placeholders (`status: "pending"`, optional `requestedBy`/`requestNote`, pre-configured `allowedOrigins`) while strictly rejecting `Global` scope (`403`), any secret-value or unexpected fields (`400`), and any collision with existing secrets (`409`), with sliding per-agent rate limiting (`429`) and `mcp_scaffold` audit logging.
  - Added cross-scope `Needs Secret` status strip pill, `All | Needs Secret | Ready` queue filter, right-rail pending indicator dots, `#secret-dialog` `"Add secret value"` promotion flow (`pending -> ready` on `POST /api/secrets/:id/update`), and explicit `deleteProject` warnings for pending scaffolds permanently deleted when an owning project is removed.
- **Sovereign Gold Web UI & Self-Hosted Font/Asset Pipeline:**
  - Bundled SIL OFL `.woff2` variable fonts (`Inter`, `Montserrat`, `Fira Code`) in `public/fonts/` and local logo `public/assets/basevault-logo.png`, served via explicit `serveStatic` allowlists under strict `font-src 'self'` CSP with zero external CDNs or runtime dependencies.
  - Implemented the 3-frame SovereignOS desktop shell (`Dashboard | Set-up` tab tray, `Dev / Simple` density mode, `Left Modules` rail, `Right Context · Scopes` rail with `<768px` overlay drawers, `100vh` outer lock with sole center-stage vertical scroll), Dark Mode + Pass 2 Light Mode AAA Sovereign Gold tokens (`#faf4e3` warm parchment rows and CLI command bars, zero `#1c1809` in Light Mode), Tier 2 solid surfaces (zero `backdrop-filter`), dual-state `Vault Locked` / `UI Session Timed Out` Unlock screen, and inline `Set-up` Agent Access cards.
- Hugging Face core origins in the UI origin-preset picker (`https://huggingface.co`, `https://router.huggingface.co`, `https://api.endpoints.huggingface.cloud`, `https://datasets-server.huggingface.co`), plus `docs/HUGGINGFACE_SETUP.md` for a Global `HF_TOKEN` secret covering Datasets, Spaces/ZeroGPU (`X-HF-Authorization`), Jobs, Endpoints, webhooks, and the official MCP server.
- Secret-free verification helper `src/verify-hf-token.mjs`: calls `POST /mcp-api/use` for `GET https://huggingface.co/api/whoami-v2` with Global-only resolution and prints only HTTP status, username, account type, and org names (never uses `/reveal` or prints tokens).

### Changed

- Updated 6-tool MCP docs (`README.md`, `llms-install.md`, `docs/USER-MANUAL.md`, `docs/SECURITY-MODEL.md`, `skills/secrets-vault/SKILL.md`) and replaced stale wording in `docs/HUGGINGFACE_SETUP.md`.
- Removed the one-click `Clear` button from Dashboard `Origin Allowlist` (all origin edits route through `Edit origins`).

### Security

- Enforced `SECRET_PENDING` (`409`) across `resolveForUse`, `resolveManyForUse`, and `revealSecretById`, skipped missing ciphertext cleanly in `rotateCredential` and `deleteProject`, and included `status`, `requestedBy`, and `requestNote` inside `v2` `metaMac` tamper protection while preserving legacy `v2` compatibility.
- Documented and tested that the outbound HTTP proxy returns `3xx` responses as-is without following redirects or forwarding `Authorization` to cross-origin CDN, Xet/LFS, or S3 hosts, and that legacy `https://api-inference.huggingface.co` is absent from presets and blocked by the `HF_TOKEN` allowlist.

## [3.1.0-beta.3] - 2026-12-14

### Added

- Self-documenting MCP discovery backed by `src/mcp-guide.mjs`:
  - `resources/list` and `resources/read` expose `basevault://guide/how-it-works` (`text/markdown`) with the complete architecture, 5-tool workflows, multi-secret form/JSON `body_template` recipes, error-recovery cookbook, and consumer boundary.
  - `prompts/list` and `prompts/get` expose `basevault_how_it_works` to load the full operating guide into an agent session.
- Plain-English newcomer explanations (*Allowed Origins*, *Body Templates*) and a **Common Errors & Instant Fixes** table in `docs/QUICKSTART.md`, linked across `README.md`, `docs/USER-MANUAL.md`, and `docs/HARNESS-SETUP.md`.

### Changed

- Upgraded `initialize.instructions`, `skills/secrets-vault/SKILL.md`, `skills/secrets-vault/references/HARNESS_CONFIGS.md`, and `llms-install.md` with complete 5-tool + multi-secret body template recipes, error recovery, and hidden-prompt setup hygiene.
- Refreshed `docs/assets/social-preview.svg` / `docs/assets/social-preview.png` (`1280×640`, `v3.1 PUBLIC BETA · MIT · ZERO DEPS`) and recaptured `docs/assets/05-agent-token-connect.png` (`2880×1800`) showing the `Secrets connect` hidden-prompt default and opt-in `--token` checkbox.

### Security

- Added explicit **Strict Consumer Boundary (Do Not Modify BaseVault)** guardrails across `initialize.instructions`, `basevault://guide/how-it-works`, and all 8 auto-installed skills prohibiting agents in other repositories from modifying BaseVault's install, vault state, daemon, or security checks (allowing source edits only when explicitly developing or forking BaseVault's own repository under the MIT license).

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

[Unreleased]: https://github.com/wdeldaybytebuster/neurosync-basevault/compare/v3.1.0-beta.3...HEAD
[3.1.0-beta.3]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.3
[3.1.0-beta.2]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.2
[3.1.0-beta.1]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0-beta.1
[3.1.0]: https://github.com/wdeldaybytebuster/neurosync-basevault/releases/tag/v3.1.0
