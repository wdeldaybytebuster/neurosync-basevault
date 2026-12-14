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

Origins are exact `scheme://host[:port]` values. No wildcards, paths, or
credentials. A secret only works on its allowlisted origins, so the same token
cannot be replayed against a host you did not choose. Provider presets add one
known origin per click.

![New Secret dialog with an explicit allowed origin](./assets/04-new-secret-origins.png)

## 4. Issue an agent token

Open **Agents → Issue token**:

1. Name the agent, for example `OpenCode Agent`.
2. Select the projects it may use. Global secrets are always readable.
3. Click **Issue token**.
4. Copy the `sva_...` value. It is shown once; only an ID and hash are stored.

The dialog also gives you a one-shot terminal command (with `--token`) and a
token-free setup prompt for the harness you select (including Antigravity (`agy`)
and Generic / Other Harness with `json`, `toml`, or `yaml` snippet formats).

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

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Browser tab does not open (Linux/macOS/container/ChromeOS) | Run `BaseVault --no-browser` to start without a browser, or `Secrets status` to print the exact `http://127.0.0.1:<port>/` URL and open it in your browser. |
| Something looks broken | Run `Secrets doctor`. It reports Node, install, permissions, daemon state, skills, and harness configs without reading secret values. |
| `Agent token (input hidden)` never appears | No TTY and no token source. Use `--token`, `--token-file`, or `SECRETS_AGENT_TOKEN`. |
| Agent says the server is missing | Restart the client after `Secrets connect`, and confirm the command path in its MCP settings. |
| `Vault unavailable` | The daemon is not running. Run `Secrets`, then unlock. |
| `The vault is locked` | Unlock in the browser. Agents cannot unlock it. |
| `... is not allowed for that destination` | Add the exact origin to that secret in the UI. |
| `Secret ... was not found in project ...` | Run `list_secrets` and copy the exact name and project. |
| Harness has no project config | Use `--scope user` (Windsurf, Cline, and Roo are user-only; OpenCode, Claude, Cursor, Antigravity, and Codex support `--scope project`). |
| OpenCode uses `.jsonc` | `Secrets connect opencode --print` and paste; comments are preserved. |

More: [HARNESS-SETUP.md](HARNESS-SETUP.md) and [USER-MANUAL.md](USER-MANUAL.md).
