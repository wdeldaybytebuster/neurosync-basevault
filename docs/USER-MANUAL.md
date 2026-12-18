# User manual — NeuroSync BaseVault

Release `v3.1.0` (`v3.1`), using vault file schema `v2`. Everything the 3-pane BaseVault cockpit UI, CLI (`BaseVault` / `Secrets`), and
MCP server expose, and how the pieces fit.

## Starting and stopping

```bash
BaseVault   # compatible alias: Secrets
```

starts the daemon if needed, waits for its discovery file, prints the URL, and
attempts to open a Chromium-based browser at `http://127.0.0.1:<port>/`. The
port is ephemeral and published only in `daemon.json` (mode `0600`). On Linux,
macOS, container, or ChromeOS environments where a browser tab does not open
automatically, open the printed URL or run `Secrets status` to display
`Daemon: http://127.0.0.1:<port>/`.

`Secrets ui` opens the UI only and exits 2 when the daemon is down. The daemon is
a detached background process; stop it with `Secrets stop`, which locks the vault
and sends `SIGTERM`. `Secrets lock` only wipes the key and leaves the daemon
running. `Secrets stop` exits 0 when the daemon was stopped or was already
stopped. A clean exit removes `daemon.lock` and `daemon.json`.

`BaseVault --no-browser` (or `Secrets --no-browser`) starts the daemon and prints
`Secrets UI: http://127.0.0.1:<port>/` without running a browser opener. Use it on
headless machines, in containers, and in ChromeOS terminals.

## First run

1. Choose **passphrase** (12+ characters) or **key code** (generated).
2. Optionally enable the second method and save the recovery code.
3. The vault is created in
   `${XDG_STATE_HOME:-$HOME/.local/state}/secrets-manager/vault.json` with mode
   `0600`; the directory is `0700`.

Both methods can coexist. Unlock happens only in the browser; the daemon never
reads a credential from argv, an environment variable, or a file.

## Screens

| Screen | What it does |
| --- | --- |
| Setup | Creates the vault and the first unlock method |
| Unlock | Verifies the passphrase or key code |
| Key code | Shows a newly generated `SVK1-...` code once |
| Vault (3-Pane Cockpit) | Collapsible Left Controls (`[`), Center Secrets Workspace, and Right Live Inspector (`]`) |
| Reveal | Shows one value for 40 seconds after a fresh check |

### 3-Pane Cockpit & Live Inspector

- **Left Pane (`[`):** Scopes (`Global`, projects, `+ New project`), Agent
  Access (live active count + `Manage Agents`), and Vault Security (configured
  credential method chips + `Change Credential`).
- **Center Pane:** Scope header, search filter with visible count, and secret
  cards. Click any secret card (outside its action buttons) to inspect its
  allowed origins in the Right Pane.
- **Right Pane (`]`):** Cryptographic Posture (`v2 · metaMac Verified`,
  `AES-256-GCM`, `HMAC-SHA256`, daemon RAM-only key), selected secret origin
  allowlist (or quick harness connect info when unselected), and the live Recent
  Audit feed backed by the authenticated `GET /api/audit?limit=25` endpoint
  (newest-first, bounded tail read across `audit.log` and `audit.log.1`).
  When the UI session is locked (`401 STEP_UP_REQUIRED` / `LOCKED`), the audit
  list clears cleanly without tearing down the UI state.
- Desktop collapsed states persist in `localStorage` under
  `neurosync.basevault.panes`. On viewports `<= 1080px`, both panes behave as
  slide-over drawers. Shortcuts `[` and `]` ignore keystrokes while typing in
  inputs, textareas, selects, or open dialogs.

![3-pane cockpit in the dark Obsidian theme](./assets/02-cockpit-dark.png)

![3-pane cockpit in the light Warm Sovereign Paper theme](./assets/03-cockpit-light.png)

<img src="./assets/07-mobile-drawer.png" width="360" alt="Mobile viewport with the left pane open as a slide-over drawer" />

### Secrets

**New secret** fields:

- **Name** — case-sensitive, used by agents. Example: `acme_github_token`.
- **Project** — Global or a named project. A project secret overrides a Global
  secret with the same name inside that project.
- **Value** — masked while typing. After saving it is never listed or returned
  by ordinary reads.
- **Allowed API origins** (*which exact websites or APIs are allowed to
  receive this key*) — one exact `scheme://host[:port]` per line (`localhost` and
  `127.0.0.1` are separate origins). Required before an agent can use the secret
  over HTTP. No wildcards, paths, or credentials. A secret can list at most 20
  origins. Presets add one known host per click; the picker includes the four
  Hugging Face core origins. See [HUGGINGFACE_SETUP.md](HUGGINGFACE_SETUP.md)
  for the Global `HF_TOKEN` definition, per-Space and per-Job origins, and
  verification.

**Edit** changes name, project, origins, or value. Leaving the value blank keeps
the current value. Renames and moves re-encrypt the value with a fresh nonce.
**Delete** is permanent.

### Projects

Projects group secrets and scope agents. The context rail shows **Global** plus
each project. Deleting a project moves its `ready` secrets to Global rather than
destroying them, while any unpopulated `pending` (`Needs Secret`) scaffolds in
that project are permanently deleted. Global secrets are always readable by any
approved agent.

### Agents

**Issue token** creates a per-agent bearer token:

- The full token is shown once. Only an ID and hash are stored, inside
  MAC-protected metadata.
- Choose the projects the agent may use. Global access is implicit.
- **Update** changes the project list; **Revoke** invalidates the token
  immediately; **Delete** removes the agent and token permanently.

The token dialog includes a harness selector covering OpenCode, Claude Code,
Cursor, Antigravity (`agy`), Windsurf, Cline, Roo Code, Codex CLI, Freebuff,
Qwen Code, VS Code / GitHub Copilot (`copilot`), Zed, and Generic / Other Harness
(with a `json`/`toml`/`yaml` snippet format picker). The options come from the
same list the CLI uses, so all 13 targets stay in sync. It displays:

- a hidden-prompt terminal command (`Secrets connect <harness>`) by default so
  tokens never enter shell history or process listings (plus an explicit opt-in
  toggle if you specifically want an inline `--token` flag), and
- a natural-language setup prompt that deliberately contains no token: hand it
  to the agent, which runs `Secrets connect <harness>` (or
  `Secrets connect generic --path <file>` / `--print --format json|toml|yaml`)
  and waits for the hidden TTY prompt so the token stays out of transcripts.

### Reveal

**Reveal** asks for the credential again, issues a single-use purpose-bound
step-up token valid for 120 seconds, and displays the value for 40 seconds.
Clipboard copy is best-effort and overwritten after 40 seconds, but OS and
browser clipboard managers may retain it. The MCP surface has no reveal tool.

![Step-up reveal dialog with a 40-second auto-hide countdown](./assets/06-step-up-reveal.png)

### Rotating credentials

**Change credential** rotates the passphrase or key code:

- Changing only the credential rewraps the master key.
- **Also rotate the master key** re-encrypts every secret under a fresh key.
  Every other credential slot must then be regenerated (new recovery code), or
  explicitly dropped. A missing choice returns `409 SECONDARY_SLOT_REQUIRED`
  and changes nothing.

## Locking: UI vs vault

| Action | Effect |
| --- | --- |
| Lock UI / session timeout | Ends browser step-up; agents keep working |
| Lock vault / `Secrets lock` / `lock_vault` | Wipes the daemon key; all agents stop until unlock |

The browser step-up window is fixed from the last verification (default 10
minutes) and is not extended by activity. The daemon key has **no inactivity
timeout**; lock explicitly when you are done.

Explicit lock drains in-flight decrypting calls under a 60-second bound. During
that window the state is `LOCKING` and new decrypts are refused.

## CLI

| Command | Behavior | Exit |
| --- | --- | --- |
| `Secrets` | Ensure daemon, open UI | 0 |
| `Secrets status [--json]` | Daemon and vault state | 0 up, 2 down |
| `Secrets stop` | Lock the vault, stop the daemon, remove stale runtime files | 0 stopped/already stopped, 1 did not exit |
| `Secrets doctor [--json]` | Check Node, install, permissions, daemon, skills, harnesses | 0 healthy, 1 hard failure |
| `Secrets audit [--limit N] [--json]` | Recent audit events, newest first | 0, 1 invalid limit |
| `Secrets lock` | Wipe the in-memory key | 0 locked/draining, 2 down |
| `Secrets backup [--out DIR]` | `DIR/secrets-backup-<ISO>/vault.json`, `0600` | 0, 1 missing vault |
| `Secrets restore <file> [--force]` | Validate, safety-copy, replace; daemon must be stopped | 0, 1 bad input, 3 running |
| `Secrets connect <harness>` | Merge MCP config, `0600`, verify | 0, 1 error |
| `Secrets mcp` | Run the stdio MCP server | protocol lifetime |
| `Secrets ui` | Open UI only | 0, 2 down |
| `Secrets version`, `Secrets --help` | Print info | 0 |

`restore` accepts `--force` for scripts but never prompts either way, so
`--force` is a compatibility no-op: it changes nothing. The
installer links both `BaseVault` and `Secrets` in `~/.local/bin` to the same
CLI entry point; a lowercase `secrets` is your own alias.

### Diagnostics

`Secrets doctor` is read-only. It checks:

- Node.js version (`>=24.0.0`)
- the `~/.local/bin/BaseVault` and `~/.local/bin/Secrets` links
- the state directory mode (`0700`) and file modes (`0600`), by mode only. It
  never reads `vault.json` or prints `daemon.json` tokens
- daemon health, version, and locked state
- installed `secrets-vault` skill locations
- known harness config files (presence only)

A stopped daemon does not fail the check. A broken install, a wrong permission,
or an old Node.js version exits 1. `--json` prints the same data as one object.

`Secrets audit` reads the metadata-only `audit.log` tail, falls back to
`audit.log.1`, and prints newest first. The default is 25 events; `--limit`
accepts 1 to 100. If no log exists yet, it prints `No audit events yet.` and
exits 0.

### Browser API additions

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /api/vault` | session + step-up | Projects, secrets, agents, configured methods, and cryptographic posture metadata |
| `GET /api/audit?limit=25` | session + step-up | Newest-first metadata-only audit tail (default `25`, max `100`, `Cache-Control: no-store`) |

## MCP tools

The agent never receives a value. Every tool returns metadata or the result of a
proxied operation.

The MCP server is also self-documenting: agents can read the built-in resource
`basevault://guide/how-it-works` (`resources/list`, `resources/read`) or load prompt
`basevault_how_it_works` (`prompts/list`, `prompts/get`) for full workflows,
body-template recipes, error recovery, and the non-modification boundary.

| Tool | Returns |
| --- | --- |
| `vault_status` | `vaultExists`, `locked`, `methods`, `projects`, timings, agent |
| `list_secrets` | Names, scopes, and `status: "pending"` for any `Needs Secret` placeholders |
| `scaffold_secret` | Creates a project-scoped metadata-only `Needs Secret` placeholder (`409` on overwrite, rejects `Global` & values) |
| `use_secret_http` | `{ status, statusText, contentType, body, truncated }` |
| `git_clone` | `{ ok, destination, branch, url, output }` |
| `lock_vault` | Locks the vault |

`scaffold_secret` rules:

- Strictly project-scoped: target `project` must be approved on the calling agent token (`Global` is refused with `403 PROJECT_NOT_ALLOWED`).
- Metadata-only: payloads carrying secret values or unknown keys are refused (`400`) without echoing or auditing the rejected value.
- No overwrite: colliding with any existing `ready` or `pending` secret returns `409`.
- `pending` entries block `use_secret_http`, `git_clone`, and UI `Reveal` with `409 SECRET_PENDING` until the human supplies the value via the **Add Secret** modal in the web UI.

`use_secret_http` rules:

- HTTPS only, except literal loopback addresses.
- Every referenced secret is authorized atomically before decrypting or
  connecting and must allow the target origin.
- **Header mode:** `secret_name` + optional `header_name` (defaults to
  `Authorization`) and `value_prefix` (defaults to `Bearer `). Raw keys use
  `header_name: "X-API-Key"` and `value_prefix: ""`.
- **Body / form template mode** (*send multiple keys in a form or JSON request body
  like OAuth 2.0 `refresh_token` without showing them to the agent*): omit
  `secret_name` (or combine header + body) and pass `body_template`, `secrets`
  (up to 16 `{ name, placeholder, value_prefix? }` entries), and
  `headers["Content-Type"]` set to `"application/x-www-form-urlencoded"` or
  `"application/json"`. Placeholders are substituted in a single pass with strict
  URL-encoding or JSON escaping (inside quoted strings).
- GET/HEAD cannot carry `body` or `body_template`. Duplicate headers are
  rejected, bodies and responses over 64 KiB are refused or truncated, and raw
  plus encoded variants of every injected secret are redacted from responses.
- One request per call. Query-string auth, HTTP Basic, AWS SigV4, OAuth device
  flow, and multi-request protocols are unsupported.

Example 3-secret OAuth 2.0 `refresh_token` call:

```json
{
  "project": "acme-api",
  "url": "https://oauth2.example.com/token",
  "method": "POST",
  "headers": { "Content-Type": "application/x-www-form-urlencoded" },
  "secrets": [
    { "name": "OAUTH_CLIENT_ID", "placeholder": "{{client_id}}" },
    { "name": "OAUTH_CLIENT_SECRET", "placeholder": "{{client_secret}}" },
    { "name": "OAUTH_REFRESH_TOKEN", "placeholder": "{{refresh_token}}" }
  ],
  "body_template": "grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}"
}
```

`git_clone` rules:

- `repo_url` must be HTTPS and its origin allowlisted.
- `destination` must be absolute and absent or empty.
- The vault runs git with an isolated environment, HTTPS-only protocol policy,
  and redirects disabled.
- Clone only; push and fetch do not exist.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `SECRETS_UI_IDLE_MS` | `600000` | Browser step-up window; minimum 30000 |
| `SECRETS_LOCK_TIMEOUT_MS` | — | Deprecated alias, still honored |
| `SECRETS_DATA_DIR` | XDG state dir | Override state location |
| `SECRETS_AGENT_TOKEN` | — | Read by the MCP server and `Secrets connect` |
| `SECRETS_CONNECT_VERIFY` | `1` | Set `0` to skip connect handshake |
| `SECRETS_INSTALL_SKILLS` | `1` | Set `0` to skip skill installation |
| `XDG_DATA_HOME` | `~/.local/share` | Install root |
| `XDG_STATE_HOME` | `~/.local/state` | State root |

Never put a vault credential in an environment variable.

## State files

| File | Purpose |
| --- | --- |
| `vault.json` | Ciphertext + authenticated plaintext metadata, `0600` |
| `vault.json.pre-restore` | Safety copy before `Secrets restore` |
| `vault.json.v1-backup-<ISO>` | Backup before automatic v1 → v2 migration |
| `usage.json` | Non-authoritative `lastUsedAt`; not MAC-protected |
| `daemon.json` | Port + local MCP capability token, `0600` |
| `daemon.lock` | Duplicate-daemon guard with PID |
| `daemon.log(.1)` | Startup/fatal output, rotates at 5 MiB |
| `audit.log(.1)` | Metadata-only audit, rotates at 5 MiB |

## Backup and recovery

```bash
Secrets backup --out /path/to/backups
# -> /path/to/backups/secrets-backup-<ISO>/vault.json
```

`restore` requires the daemon to be stopped and validates the file before
replacing anything:

```bash
Secrets lock
# stop the daemon process
Secrets restore /path/to/vault.json
Secrets
```

Keep the passphrase or key code separately from the backup. There is no reset,
recovery email, backdoor, or server-side copy. A lost credential with no
recovery code cannot be recovered.

### v1 → v2 migration

A v1 vault migrates automatically on the next unlock. Before writing v2, the
daemon creates `vault.json.v1-backup-<ISO>` (`0600`). Values are not re-encrypted
during migration. To roll back: stop the daemon, move the v2 file aside, copy the
backup to `vault.json`, start `Secrets`, and unlock with the original credential.
Never roll back to a credential you have since rotated.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Browser does not open | Open the URL printed by `Secrets`, or run `Secrets status` to print `Daemon: http://127.0.0.1:<port>/` |
| `status` exits 2 | Daemon down: run `Secrets` |
| Agent sees `locked: true` | Unlock in the browser; agents cannot unlock |
| `PROJECT_NOT_ALLOWED` | Update the agent's project list in the UI |
| Origin refused | Add the exact scheme + host + port to the secret (note `localhost` vs `127.0.0.1` are distinct origins) |
| Git auth failed | The token lacks repository access or its origin is not allowlisted |
| Config write failed | The file may not be valid JSON/TOML; fix it or use `--print` |
| Lost UI session | Re-verify the credential; agents are unaffected |

See also [Common Errors & Instant Fixes](QUICKSTART.md#common-errors--instant-fixes).

Logs are metadata-only. `daemon.log` covers startup failures; `audit.log` covers
unlock, reveal, agent, and configuration events.

## Manual uninstall

Removing the app does not delete your encrypted vault. The two are separate:

1. Stop the daemon (locks the vault):

   ```bash
   Secrets stop   # alias: BaseVault stop
   ```

2. Remove the installed app and command links (safe to skip the data step
after this):

   ```bash
   rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/secrets-manager"
   rm -f "$HOME/.local/bin/BaseVault" "$HOME/.local/bin/Secrets"
   rm -rf "$HOME/.agents/skills/secrets-vault" \
     "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/secrets-vault" \
     "$HOME/.claude/skills/secrets-vault" \
     "$HOME/.gemini/skills/secrets-vault" \
     "$HOME/.qwen/skills/secrets-vault" \
     "$HOME/.copilot/skills/secrets-vault" \
     "$HOME/.codex/skills/secrets-vault" \
     "$HOME/.cursor/skills/secrets-vault"
   rm -rf ./neurosync-basevault   # your clone, if you still have it
   ```

   Also remove the `secrets` MCP server entry from each harness config (or
   restore the timestamped backup `Secrets connect` left), and remove the
   `export PATH="$HOME/.local/bin:$PATH"` line from `~/.bashrc` or `~/.zshrc`
   if you added only it for BaseVault.

3. Your encrypted data still lives at
   `${XDG_STATE_HOME:-$HOME/.local/state}/secrets-manager` (`vault.json`,
   `audit.log`, backups). **Deleting it is permanent and separate:** there is
   no reset or recovery, and a lost credential cannot be recovered. Only then,
   if you are sure and have kept any backup you need elsewhere:

   ```bash
   rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/secrets-manager"
   ```

   If you keep the state directory, you can reinstall later with `./install.sh`
   and unlock the same vault.
