# NeuroSync BaseVault - self-install for Cline and autonomous agents

This file is for an agent. Follow the steps in order. Do not skip the checks.
Never ask the human to paste a secret or an agent token into chat. Never write a
token to a file, command line, URL, log, or commit.

## What this installs

NeuroSync BaseVault is a local encrypted credential vault. A human unlocks it in
a loopback web UI. Agents use credentials by name through MCP. The vault makes
the HTTP request or private git clone itself, so the plaintext never reaches the
agent context.

- Runtime: Node.js 24 or newer, no dependencies
- Vault file: encrypted with AES-256-GCM, schema v2
- MCP tools (6): `vault_status`, `list_secrets`, `scaffold_secret`, `use_secret_http`, `git_clone`, `lock_vault`
  (`scaffold_secret` creates project-scoped metadata-only `Needs Secret` placeholders — never accepts secret values, refuses `Global` scope and overwrites — for the human to fill in the web UI)

## Requirements

```bash
node --version    # must print v24.x or newer
git --version
bash --version
```

If Node.js is older than 24, stop and ask the human to install Node.js 24.

## 1. Clone

```bash
git clone https://github.com/wdeldaybytebuster/neurosync-basevault.git
cd neurosync-basevault
```

If the directory already exists, run `git pull --ff-only` instead.

## 2. Install

```bash
./install.sh
export PATH="$HOME/.local/bin:$PATH"
```

The installer copies the app to `${XDG_DATA_HOME:-$HOME/.local/share}/secrets-manager`
and links `BaseVault` and `Secrets` into `~/.local/bin`. It also installs the
`secrets-vault` skill into every supported harness directory that exists.

Set `SECRETS_INSTALL_SKILLS=0` before `./install.sh` to skip the skill.

## 3. Start the daemon and let the human unlock it

```bash
BaseVault --no-browser
```

This prints a URL such as `http://127.0.0.1:<port>/`. Open it in a browser on the
same machine, or tell the human the exact URL.

Then ask the human to do these steps. Do not ask for the token.

1. Create the vault, or unlock it with the passphrase or key code.
2. Add a project if the client needs project-scoped secrets.
3. Open **Manage Agents**, choose **Issue token**, name the agent, and select only
   the projects it needs. Global secrets are always readable by approved agents.
4. Copy the `sva_...` token. It is shown once. The human keeps it.

If the vault is already unlocked, skip the unlock step. If `BaseVault status`
reports `locked: true`, wait for the human. Do not retry in a loop.

## 4. Connect the client

Run the connect command for the harness:

```bash
BaseVault connect <harness>
```

Valid harness names: `opencode`, `claude`, `cursor`, `antigravity` (`agy`),
`windsurf`, `cline`, `roo`, `codex`, `freebuff`, `qwen`, `vscode` (`copilot`),
`zed`, and `generic`.

The command asks for the token at a hidden prompt. Hand the terminal to the
human for that prompt. Never pass the token with `--token` from an agent session,
because it would appear in the transcript and shell history. Use `--token-file`
only when the human already created a `0600` (owner-only) file. `--scope project`
automatically adds newly written config files to `.git/info/exclude` inside Git
repositories, and `--print` outputs `<PASTE_YOUR_SVA_TOKEN_HERE>` unless
`--with-token` is passed.

For an unlisted client:

```bash
BaseVault connect generic --print --format json
```

Paste the printed block into the client config yourself, then add the token with
the client's own secret store or hidden prompt.

## 5. Verify

```bash
BaseVault doctor
```

Expect `Result: healthy`, 8 of 8 skills, and the harness config detected. If a
check fails, fix that check before you continue. `BaseVault doctor --json` gives
machine-readable output.

Also verify the MCP handshake with the client, or run:

```bash
BaseVault status
```

## 6. First agent calls

Call the tools in this order:

1. `vault_status` with no arguments.
2. `list_secrets` with `{ "project": "<exact name from vault_status>" }`, or with
   no project for Global-only access.
3. `use_secret_http` or `git_clone` with the exact secret name.

Example:

```json
{ "project": "acme-api", "secret_name": "acme_github_token", "url": "https://api.github.com/user" }
```

The result contains the HTTP status and body. It never contains the token.

For multi-secret form or JSON endpoints (such as an OAuth 2.0 `refresh_token`
request), `use_secret_http` also accepts `body_template` + `secrets` with an
explicit UTF-8 `Content-Type` of `"application/x-www-form-urlencoded"` or
`"application/json"`. Agents can also read the built-in MCP resource
`basevault://guide/how-it-works` (`prompts/get` `basevault_how_it_works`) for
the complete operating manual.

## Rules for the agent

- **Strict Consumer Boundary (Do Not Modify BaseVault):** When assisting a user in
  any other project or repository, treat BaseVault as an immutable local security
  boundary. NEVER modify or bypass `~/.local/share/secrets-manager`,
  `~/.local/state/secrets-manager`, the daemon, CLI, or origin allowlists, and
  never export secrets to `.env`. Only edit BaseVault's source code when the
  human opens BaseVault's own repo under the MIT license.
- Never ask the human to paste a secret, passphrase, key code, or agent token.
- Never request a secret value. No tool returns one.
- Never write a token to a file, command line, URL, commit, log, or chat message.
- If the vault is locked, ask the human to unlock it in the browser.
- If a secret is missing, list the names that exist and ask the human to add it.
- If an origin is refused, tell the human the exact origin to allowlist.
- Use one agent token per agent and only the projects that agent needs.
- Treat `401` and `403` as credential or permission problems. Report them. Do
  not retry blindly.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `Vault unavailable: the Secrets daemon is not running` | Run `BaseVault --no-browser`. |
| `The vault is locked.` | Ask the human to unlock the UI. |
| `Secret ... was not found` | Run `list_secrets` and use the exact name. |
| `is not allowed for that destination` | Ask the human to add the exact origin to that secret. |
| `401` or `403` from the API | The credential or its scopes are wrong. Report it. |
| `doctor` reports a missing skill | Re-run `./install.sh` with `SECRETS_INSTALL_SKILLS=1`. |
| Browser cannot open the URL | Use the printed URL on the same machine, or an SSH tunnel to the loopback port. |

Full documentation: `README.md`, `docs/QUICKSTART.md`, `docs/HARNESS-SETUP.md`,
and `docs/USER-MANUAL.md`.
