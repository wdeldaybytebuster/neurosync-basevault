# Quickstart — NeuroSync BaseVault

From zero to an agent using a credential by name in about five minutes.

## 1. Install

```bash
node --version        # 24 or newer
git clone https://github.com/wdeldaybytebuster/neurosync-basevault.git
cd neurosync-basevault
./install.sh
```

Add the command to your shell if the installer says it is missing from `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Put that line in `~/.bashrc` or `~/.zshrc` to keep it.

The runtime lands in `${XDG_DATA_HOME:-$HOME/.local/share}/secrets-manager`
with both `~/.local/bin/BaseVault` and `~/.local/bin/Secrets` linked to the CLI.
The `secrets-vault` skill is installed to `~/.agents/skills/secrets-vault`, and
also into `~/.config/opencode/skills/secrets-vault`,
`~/.claude/skills/secrets-vault`, `~/.gemini/skills/secrets-vault`,
`~/.qwen/skills/secrets-vault`, `~/.copilot/skills/secrets-vault`,
`~/.codex/skills/secrets-vault`, and `~/.cursor/skills/secrets-vault` (8 targets
in all) when the corresponding parent directories exist. Skip it with
`SECRETS_INSTALL_SKILLS=0 ./install.sh`.

## 2. Create the vault

```bash
BaseVault   # alias: Secrets
```

It starts the daemon and prints (and attempts to open)
`http://127.0.0.1:<port>/`. On Linux, macOS, containers, ChromeOS, or any
headless machine, run `BaseVault --no-browser` to start the daemon and print the
URL only, or run `Secrets status` to print the exact
`Daemon: http://127.0.0.1:<port>/` URL and open it manually. Choose an unlock
method:

- **Passphrase** — 12+ characters, scrypt-hardened.
- **Key code** — a generated `SVK1-...` code, shown once.

You may configure both. Save the key code and any recovery code in a password
manager and on paper, separate from the vault file. There is no reset.

![First-run setup screen for creating a vault](./assets/01-first-run-setup.png)

## 3. Add a secret

1. Create a project, for example `acme-api`.
2. Click **New secret**.
3. Name it `acme_github_token` (names are case-sensitive).
4. Paste the token value; the field stays masked.
5. Add the exact origin the secret may reach, one per line:

   ```text
   https://api.github.com
   ```

6. Save.

**Allowed Origins** means "which exact websites or APIs are allowed to receive
this key": each entry is an exact `scheme://host[:port]` with no wildcards,
paths, or credentials. Note that `http://localhost:8080` and
`http://127.0.0.1:8080` are separate origins. A secret only works on its
allowlisted origins, so the same key cannot be replayed against a host you did
not approve. Provider presets add one known origin per click; the picker includes the four
Hugging Face core origins (see [HUGGINGFACE_SETUP.md](HUGGINGFACE_SETUP.md) for a
global `HF_TOKEN`).

![New Secret dialog with an explicit allowed origin](./assets/04-new-secret-origins.png)

## 4. Issue an agent token

Open **Agents → Issue token**:

1. Name the agent, for example `OpenCode Agent`.
2. Select the projects it may use. Global secrets are always readable.
3. Click **Issue token**.
4. Copy the `sva_...` value. It is shown once; only an ID and hash are stored.

The dialog also copies a **hidden-prompt terminal command** (`Secrets connect <harness>`)
by default so your token stays out of shell history and process lists (with an
opt-in toggle if you specifically want an inline `--token` flag), plus a
token-free setup prompt for your agent (covering Antigravity (`agy`) and Generic
/ Other Harness with `json`, `toml`, or `yaml` snippet formats).

![Agent token dialog with a harness selector and connect command](./assets/05-agent-token-connect.png)

## 5. Connect your harness

```bash
Secrets connect opencode
```

Replace `opencode` with `claude`, `cursor`, `antigravity` (or alias `agy`),
`windsurf`, `cline`, `roo`, `codex`, `freebuff`, `qwen`, `vscode` (or alias
`copilot`), or `zed`. For any other client, run
`Secrets connect generic --print --format json|toml|yaml` (or pass
`--path <file>` for JSON/TOML merging). When prompted:

```text
Agent token (input hidden):
```

Paste the token. Input is not echoed and the token is not logged. The command
merges the existing client configuration, preserves unrelated servers, writes
the file with mode `0600`, saves a timestamped backup, and runs an MCP
initialization + `tools/list` handshake.

Restart the client, then ask the agent to call `vault_status`.

## 6. First real call

Ask the agent:

> Call `list_secrets` for project `acme-api`, then use `use_secret_http` to GET
> `https://api.github.com/user` with the token you find.

Expected behavior:

- `list_secrets` returns a name such as `acme_github_token`, never the value.
- `use_secret_http` returns `{ status: 200, body: ... }`.
- Neither response contains the credential.

If the agent needs a private repository instead, use `git_clone` with the same
project and secret name and an absolute destination path.

For APIs that take multiple secrets in the request body — such as an OAuth 2.0
`refresh_token` exchange — **Body Templates** (`body_template` + `secrets` on
`use_secret_http`) let the daemon substitute and encode up to 16 secrets into a
form (`application/x-www-form-urlencoded`) or JSON (`application/json`) body
without showing any of them to the agent.

## 7. Lock and back up

```bash
Secrets lock
Secrets backup --out ~/backups
Secrets status
Secrets doctor
Secrets audit --limit 10
```

**Lock vault** wipes the in-memory key; agents stop until you unlock again. The
browser's **Lock UI** only ends the browser step-up session and does not revoke
agents. The daemon key has no inactivity timeout, so lock explicitly.

`Secrets stop` locks the vault and stops the background daemon. `Secrets doctor`
checks Node, the installed commands, state permissions, the daemon, installed
skills, and harness config presence. It never reads secret values. `Secrets
audit` prints the metadata-only event log.

Backups contain ciphertext plus plaintext metadata. Keep the credential separate
from the backup.

## Common Errors & Instant Fixes

| Symptom / Error | Instant Fix |
| --- | --- |
| Vault locked (`LOCKED` / `The vault is locked`) | Unlock BaseVault in the browser UI. Agents cannot unlock the vault for you. |
| Origin refused (`DESTINATION_NOT_ALLOWED` / `is not allowed for that destination`) | Open the secret in the UI and add the exact `scheme://host[:port]` origin (for example `https://api.github.com`). |
| `localhost` vs `127.0.0.1` mismatch | `localhost` and `127.0.0.1` are distinct allowed origins. Also check the Host header: the daemon UI/API only accepts `127.0.0.1:<port>`. |
| `Secret ... was not found in project ...` or `PROJECT_NOT_ALLOWED` | Ask the agent to run `list_secrets` for exact casing, and verify your agent token is scoped to that project in **Agents**. |
| `UNRESOLVED_PLACEHOLDER` / `INVALID_CONTENT_TYPE` | Every `{{placeholder}}` in `body_template` must appear in `secrets[]` (and vice versa), with `Content-Type` set to UTF-8 `application/x-www-form-urlencoded` or `application/json`. |
| Something looks broken | Run `BaseVault doctor` (or `Secrets doctor`). It checks Node, binaries, `0700`/`0600` permissions, daemon reachability, 8 skill installs, and harness configs without reading secret values. |
| Browser tab does not open (Linux/macOS/container/ChromeOS) | Run `BaseVault --no-browser` to start without a browser, or `Secrets status` to print the exact `http://127.0.0.1:<port>/` URL and open it manually. |
| `Agent token (input hidden)` never appears | Non-interactive shell with no TTY. Pass `--token-file <path>` (`0600`) or `SECRETS_AGENT_TOKEN`. |
| Agent says the server is missing | Restart the client after `Secrets connect`, and run `BaseVault doctor` to confirm its config entry. |
| `Vault unavailable` | The daemon is not running. Run `BaseVault` (or `Secrets`), then unlock. |
| Harness has no project config | Use `--scope user` (Windsurf, Cline, and Roo are user-only; other harnesses write `--scope project` and auto-exclude via `.git/info/exclude`). |
| OpenCode uses `.jsonc` | Run `Secrets connect opencode --print --with-token` (or paste into `<PASTE_YOUR_SVA_TOKEN_HERE>`) so comments are preserved. |

More: [HARNESS-SETUP.md](HARNESS-SETUP.md) and [USER-MANUAL.md](USER-MANUAL.md).
