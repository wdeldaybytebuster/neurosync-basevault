<p align="center">
  <img src="./docs/assets/basevault-icon.svg" width="112" height="112" alt="NeuroSync BaseVault Golden Shield and Cognitive Spanner icon" />
</p>

<h1 align="center">NeuroSync BaseVault</h1>

<p align="center">
  <strong>Sovereign Secrets &amp; Credential Vault</strong><br />
  A standalone, zero-dependency encrypted secrets manager for AI coding agents.<br />
  The first foundational module of the rebuilt NeuroSync suite.
</p>

<p align="center">
  <a href="https://github.com/wdeldaybytebuster/neurosync-basevault/actions/workflows/ci.yml"><img src="https://github.com/wdeldaybytebuster/neurosync-basevault/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <img src="https://img.shields.io/badge/version-v3.1.0--beta.3-D4AF37" alt="v3.1.0-beta.3" />
  <img src="https://img.shields.io/badge/license-MIT-10B981" alt="License MIT" />
  <img src="https://img.shields.io/badge/node-%3E%3D24-339933" alt="Node.js 24 or newer" />
  <img src="https://img.shields.io/badge/dependencies-0-08090C" alt="Zero runtime dependencies" />
</p>

> **Public Beta `v3.1.0-beta.3` · Open-Core.** The Core is permanently MIT.
> Testing the Beta? [Send feedback](https://github.com/wdeldaybytebuster/neurosync-basevault/issues/new?template=beta_feedback.yml)
> and [star the repository](https://github.com/wdeldaybytebuster/neurosync-basevault)
> so other developers and agents can find it.
>
> [Sponsor BaseVault](./SPONSORS.md) · [Roadmap](./ROADMAP.md) · [Changelog](./CHANGELOG.md) · [Agent self-install](./llms-install.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/02-cockpit-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/03-cockpit-light.png" />
  <img src="./docs/assets/02-cockpit-dark.png" alt="NeuroSync BaseVault 3-pane cockpit with a selected secret and a live audit inspector" />
</picture>

*The collapsible 3-pane cockpit (`[` / `]`) with a live audit inspector on the right. Demo data only.*

**Package `v3.1.0` · Public Beta `v3.1.0-beta.3` · Vault schema `v2`**

Your agent gets a credential **by name**, never by value. HTTP calls and private
git clones are proxied through a loopback daemon that decrypts the secret, injects
it into one allowlisted request, and returns only the result. The plaintext never
enters the model context, the MCP transcript, or your source tree.

- **AES-256-GCM at rest**, authenticated metadata, scrypt or 256-bit key-code unlock
- **Zero runtime dependencies** — Node.js 24 `node:crypto`, `node:http`, and a stdio JSON-RPC loop
- **Loopback-only** web UI and MCP bridge on an ephemeral port
- **Per-agent tokens** scoped to projects, stored as hashes, revocable in the UI
- **Exact-origin allowlists** (*Allowed Origins* = which exact `scheme://host[:port]` websites or APIs are allowed to receive a key; no wildcards)
- **Self-documenting MCP & agent boundary** — exposes its built-in guide via MCP resource `basevault://guide/how-it-works` and prompt `basevault_how_it_works`, and ships with strict non-modification guardrails in its auto-installed skills
- **No reveal tool over MCP** — values can only be revealed in the browser after a fresh credential check
- **One-command setup** for OpenCode, Claude Code, Cursor, Antigravity (`agy`), Windsurf, Cline, Roo Code, Codex CLI, Freebuff, Qwen Code, VS Code / GitHub Copilot (`copilot`), Zed, and Generic MCP clients

## How it works

```
 Chromium browser ── HTTP loopback ──┐
                                    ├── one daemon on 127.0.0.1:<ephemeral port>
 AI harness ── stdio MCP ────────────┘        │
                                              └── vault.json (ciphertext)
```

The MCP server in `src/mcp.mjs` is a thin local client. It reads the daemon port
and a `0600` capability token from `daemon.json`, then forwards tool calls. The
daemon owns the unlocked master key in RAM and performs the network request. It
never returns the credential, and the MCP surface has no reveal or export tool.

## Requirements

- **Linux, container/ChromeOS, or macOS** with `bash` or `zsh` (developed on Debian 13)
- **Node.js 24 or newer**
- `git` on `PATH` for private clones
- A Chromium-based browser for the preferred launch path

The daemon targets POSIX systems (Linux, containers/ChromeOS, and macOS). `Secrets connect`
also knows the macOS and Windows editor paths for Cline and Roo Code. If a browser tab does
not open automatically (common on headless, container, or ChromeOS setups), open the URL
printed by `Secrets` or run `Secrets status` to display `Daemon: http://127.0.0.1:<port>/`.

The command is installed as **`BaseVault`** (with **`Secrets`** kept as an
identical symlink alias for backwards compatibility). Existing agent configs,
state directories (`secrets-manager`), and MCP tool names remain unchanged.

## Install

```bash
git clone https://github.com/wdeldaybytebuster/neurosync-basevault.git
cd neurosync-basevault
./install.sh
export PATH="$HOME/.local/bin:$PATH"   # add to ~/.bashrc or ~/.zshrc
BaseVault                              # alias: Secrets
BaseVault --no-browser                 # start and print the URL only
```

The installer copies the runtime to
`${XDG_DATA_HOME:-$HOME/.local/share}/secrets-manager`, links both
`~/.local/bin/BaseVault` and `~/.local/bin/Secrets`, and installs the
`secrets-vault` skill to `~/.agents/skills/secrets-vault` (plus
`~/.config/opencode/skills/secrets-vault`, `~/.claude/skills/secrets-vault`,
`~/.gemini/skills/secrets-vault`, `~/.qwen/skills/secrets-vault`,
`~/.copilot/skills/secrets-vault`, `~/.codex/skills/secrets-vault`, and
`~/.cursor/skills/secrets-vault` — 8 targets in all, the last 7 only when the
parent OpenCode, Claude, Gemini/Antigravity, Qwen, Copilot, Codex, or Cursor
directories exist). Set `SECRETS_INSTALL_SKILLS=0` to skip the skill.

The swap is atomic: an existing install is moved aside and restored if the copy
or either command link fails.

## Quickstart

1. Run `BaseVault` (or `Secrets`). It starts the daemon and prints (and attempts to open)
   `http://127.0.0.1:<port>/`. On a headless machine, container, or ChromeOS, run
   `BaseVault --no-browser` to start the daemon and print the URL only, or run
   `BaseVault status` (or `Secrets status`) to see the exact
   `http://127.0.0.1:<port>/` URL and open it manually.
2. Create the vault with a passphrase (12+ characters) or a generated key code.
   Save the key code and any recovery code offline.
3. Add a project such as `acme-api`, then **New secret**. Give it a name, value,
   and the exact API origin it may reach, for example `https://api.github.com`.
4. Open **Agents → Issue token**, name the agent, choose its projects, and copy
   the `sva_...` token. It is shown once.
5. Connect your harness:

   ```bash
   Secrets connect opencode
   ```

   Paste the token at the hidden prompt. The command merges the client config,
   writes `0600`, keeps a timestamped backup, and verifies the MCP handshake.

6. Ask the agent to call `vault_status`, then `list_secrets`.
7. Run `BaseVault doctor` to confirm Node, install, permissions, daemon,
   skills, and harness config are healthy.

Quickstart and common error fixes: [docs/QUICKSTART.md](docs/QUICKSTART.md#common-errors--instant-fixes).

## Connect a harness

`Secrets connect <harness>` handles paths, formats, and existing config for you.

| Harness | Command | Scopes | User config | Project config |
| --- | --- | --- | --- | --- |
| OpenCode | `Secrets connect opencode` | user, project | `~/.config/opencode/opencode.json` | `./opencode.json` |
| Claude Code | `Secrets connect claude` | user, project | `~/.claude.json` | `./.mcp.json` |
| Cursor | `Secrets connect cursor` | user, project | `~/.cursor/mcp.json` | `./.cursor/mcp.json` |
| Antigravity (`agy`) | `Secrets connect antigravity` (or `agy`) | user, project | `~/.gemini/config/mcp_config.json` (fallback: existing `~/.gemini/antigravity/mcp_config.json`) | `./.agents/mcp_config.json` |
| Windsurf | `Secrets connect windsurf` | user | `~/.codeium/windsurf/mcp_config.json` | — |
| Cline | `Secrets connect cline` | user | VS Code globalStorage | — |
| Roo Code | `Secrets connect roo` | user | VS Code globalStorage | — |
| Codex CLI | `Secrets connect codex` | user, project | `~/.codex/config.toml` | `./.codex/config.toml` |
| Freebuff | `Secrets connect freebuff` | user, project | `~/.agents/mcp.json` | `./.agents/mcp.json` |
| Qwen Code | `Secrets connect qwen` | user, project | `~/.qwen/settings.json` | `./.qwen/settings.json` |
| VS Code / Copilot (`copilot`) | `Secrets connect vscode` (or `copilot`) | user, project | `$COPILOT_HOME/mcp-config.json` (fallback `~/.copilot/mcp-config.json`) | `./.mcp.json` |
| Zed | `Secrets connect zed` | user, project | `~/.config/zed/settings.json` | `./.zed/settings.json` |
| Generic | `Secrets connect generic --print --format json\|toml\|yaml` (or `--path <file>`) | print / `--path` | stdout or `--path <file>` | — |

Options: `--scope user|project`, `--path <file>`, `--token`, `--token-file` (`0600`),
`--print`, `--with-token`, `--format json|toml|yaml`, `--no-verify`, `--list`.

The token can come from `--token`, `--token-file` (requiring strict `0600`
permissions with no group/world access), `SECRETS_AGENT_TOKEN`, or a hidden TTY
prompt. It is never echoed or logged, and `--print` outputs a
`<PASTE_YOUR_SVA_TOKEN_HERE>` placeholder unless `--with-token` is passed. Use
the hidden prompt default in the UI (recommended, or when an agent runs the
command) so tokens stay out of shell history and transcripts; use `--token` only
when explicitly opted into in a shell you control. Project-scope writes inside
a Git repo are also excluded via `.git/info/exclude`.

The UI token dialog also offers a harness selector with a ready-to-paste command
and a token-free setup prompt for your agent.

![Agent token connect dialog with a 13-harness selector and a token-free setup prompt](./docs/assets/05-agent-token-connect.png)

Per-harness details and manual entries: [docs/HARNESS-SETUP.md](docs/HARNESS-SETUP.md).

## What an agent sees

```text
vault_status                         -> { vaultExists, locked, projects, ... }
list_secrets { "project": "acme-api" }
                                     -> [{ name: "acme_github_token", scope: "project" }]
scaffold_secret {
  "project": "acme-api",
  "secret_name": "acme_webhook_secret",
  "allowed_origins": ["https://hooks.example.com"],
  "note": "Incoming webhook signing key"
}
                                     -> { ok: true, secret: { name, status: "pending", ... } }
use_secret_http {
  "project": "acme-api",
  "secret_name": "acme_github_token",
  "url": "https://api.github.com/user"
}
                                     -> { status: 200, body: "..." }   # no token
git_clone {
  "project": "acme-api",
  "secret_name": "acme_github_token",
  "repo_url": "https://github.com/your-org/example-repo.git",
  "destination": "/home/you/code/example-repo"
}
                                     -> { ok: true, destination: "..." }
```

BaseVault exposes a 6-tool MCP surface (`vault_status`, `list_secrets`,
`scaffold_secret`, `use_secret_http`, `git_clone`, `lock_vault`).
`scaffold_secret` lets an agent request a missing credential cleanly without
touching plaintext: it creates a **project-scoped, metadata-only `Needs Secret`
placeholder** (`403` on `Global`, `400` if any value key is sent, `409` on any
overwrite), surfaces in the UI's cross-scope `Needs Secret` queue, and returns
`409 SECRET_PENDING` on use/reveal until the human enters the value. Deleting a
project moves its `ready` secrets to `Global` while permanently removing any
unpopulated `pending` scaffolds.

`use_secret_http` sends one request to an allowlisted origin. It supports header
injection (`header_name` defaults to `Authorization`, `value_prefix` defaults to
`Bearer `; raw keys use `header_name: "X-API-Key"` with `value_prefix: ""`),
**Body Templates** (`body_template` + `secrets` — send multiple keys in a
`application/x-www-form-urlencoded` or `application/json` request body such as
an OAuth 2.0 refresh without showing them to the agent, up to 16 secrets per
request), or both combined. Every referenced secret must allow the target
origin, and raw plus URL/JSON-encoded secret variants are redacted from
responses. Query-string keys, HTTP Basic, AWS SigV4, multi-request OAuth device
flow, and git push are unsupported.

Agents can read the complete built-in manual and error recovery rules directly
through MCP resource `basevault://guide/how-it-works` or prompt
`basevault_how_it_works`.

## Security at a glance

- Random 256-bit master key, created per vault, held only in daemon RAM
- AES-256-GCM with a fresh 96-bit nonce per encryption; AAD binds vault, secret
  id, scope, and name
- Metadata MAC (HMAC-SHA256 over canonical JSON) verified on unlock and rewritten
  on every persist; tampering fails closed
- Passphrase unlock uses scrypt `N=65536, r=8, p=1`; key codes are 32 random bytes
- Daemon binds `127.0.0.1` only, validates the exact `Host` header, and rejects
  cross-origin browser requests with CSRF tokens and a strict CSP
- Agent tokens are stored as hashes inside MAC-protected metadata and scoped to
  specific projects
- Outbound requests reject private, loopback, link-local, CGNAT, and metadata
  addresses, pin the resolved IP, and disable git redirects
- State files are written atomically with `0600`; `audit.log` is metadata-only

It does **not** protect against a compromised user account, root, malware, a
leaked unlocked session, or a malicious destination you chose to allow. Secret
names, project names, and allowed origins are stored in plaintext metadata; only
values are encrypted.

Full design and threat model: [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## NeuroSync 3-Pane Cockpit

The browser UI is a zero-blur, edge-optimized 3-pane cockpit (Sovereign Obsidian
dark and Warm Sovereign Paper light themes):

- **Left Pane (`[`):** Scopes (`Global`, projects, `+ New project`), Agent
  Access (live active token count + `Manage Agents`), and Vault Security (active
  unlock methods + `Change Credential`).
- **Center Pane:** Scope header, search filter, and Secret cards (`Reveal`,
  `Edit`, `Delete`; click a card to inspect its origin allowlist).
- **Right Pane (`]`):** Cryptographic Posture (`v2 · metaMac Verified`,
  `AES-256-GCM`, RAM-only key), selected secret origin allowlist (or quick
  harness connect info), and live Recent Audit feed backed by
  `GET /api/audit?limit=25`.

Pane states persist in `localStorage` (`neurosync.basevault.panes`) and collapse
into slide-over drawers on narrow viewports.

## CLI

Both `BaseVault` and `Secrets` invoke the same binary:

| Command | Behavior |
| --- | --- |
| `BaseVault` / `Secrets` | Start the daemon if needed and open the web UI |
| `BaseVault --no-browser` | Start the daemon and print the URL, with no browser opener |
| `Secrets status [--json]` | Report daemon and vault state; exit 2 when down |
| `Secrets stop` | Lock the vault and stop the daemon |
| `Secrets doctor [--json]` | Check Node, install, permissions, daemon, skills, harnesses |
| `Secrets audit [--limit N] [--json]` | Print recent audit events (default 25, max 100) |
| `Secrets lock` | Lock the vault and wipe the in-memory key |
| `Secrets backup [--out DIR]` | Write a `0600` copy of `vault.json` |
| `Secrets restore <file> [--force]` | Restore while the daemon is stopped; `--force` is a compatibility no-op (restore never prompts) |
| `Secrets connect <harness>` | Merge MCP config for a harness |
| `Secrets mcp` | Run the MCP server on stdio |
| `Secrets ui` | Open the UI only |
| `Secrets version` | Print the version |
| `Secrets --help` | Print usage for every command |

State lives in `${XDG_STATE_HOME:-$HOME/.local/state}/secrets-manager`.
`SECRETS_DATA_DIR` overrides it; `SECRETS_AGENT_TOKEN` is read only by the MCP
server. There is no inactivity auto-lock of the daemon key — lock explicitly.

## Documentation

- [Quickstart & Common Errors](docs/QUICKSTART.md#common-errors--instant-fixes)
- [Harness setup](docs/HARNESS-SETUP.md)
- [User manual](docs/USER-MANUAL.md)
- [Hugging Face global HF_TOKEN setup](docs/HUGGINGFACE_SETUP.md)
- [Security model](docs/SECURITY-MODEL.md)
- [Agent skill](skills/secrets-vault/SKILL.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Development

```bash
node --version        # must be 24+
node --test           # full suite
node --check bin/secrets.mjs src/*.mjs public/*.js
bash -n install.sh
```

No build step, no dependencies, no external network access in tests. Tests use
temporary directories and never touch the live vault.

## License

MIT. See [LICENSE](LICENSE).
