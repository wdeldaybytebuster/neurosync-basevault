# Harness setup — NeuroSync BaseVault

`Secrets connect` (also callable as `BaseVault connect`) writes the MCP client configuration for you. It merges into
the existing file instead of replacing it, preserves unrelated servers and keys,
writes mode `0600`, and creates a timestamped backup beside the file before any
change.

```bash
Secrets connect --list
```

lists the harnesses and the paths resolved on this machine.

## UI Token & Connect Workflow

![Agent token issued dialog with a 13-harness selector and a token-free setup prompt](./assets/05-agent-token-connect.png)

*The dialog shows an ephemeral demo token from a destroyed test vault. Never paste a real `sva_` token into an issue or chat.*

| Harness | Alias | Scopes | User config | Project config |
| --- | --- | --- | --- | --- |
| `opencode` | — | user, project | `~/.config/opencode/opencode.json` | `./opencode.json` |
| `claude` | — | user, project | `~/.claude.json` | `./.mcp.json` |
| `cursor` | — | user, project | `~/.cursor/mcp.json` | `./.cursor/mcp.json` |
| `antigravity` | `agy` | user, project | `~/.gemini/config/mcp_config.json` (fallback: existing `~/.gemini/antigravity/mcp_config.json`) | `./.agents/mcp_config.json` |
| `windsurf` | — | user | `~/.codeium/windsurf/mcp_config.json` | — |
| `cline` | — | user | VS Code globalStorage | — |
| `roo` | — | user | VS Code globalStorage | — |
| `codex` | — | user, project | `~/.codex/config.toml` | `./.codex/config.toml` |
| `freebuff` | — | user, project | `~/.agents/mcp.json` | `./.agents/mcp.json` |
| `qwen` | — | user, project | `~/.qwen/settings.json` | `./.qwen/settings.json` |
| `vscode` | `copilot` | user, project | `$COPILOT_HOME/mcp-config.json` (fallback `~/.copilot/mcp-config.json`) | `./.mcp.json` |
| `zed` | — | user, project | `~/.config/zed/settings.json` | `./.zed/settings.json` |
| `generic` | — | print / `--path` | stdout or `--path <file>` | — |

## Token input

All harnesses accept the same sources, in this order:

| Source | Use when |
| --- | --- |
| Hidden TTY prompt | **Default** when none of the sources below is set (and default copied UI command — keeps tokens out of shell history) |
| `--token-file <path>` | A secret manager wrote a file with strict `0600` permissions (owner read/write only; zero group or world bits) |
| `SECRETS_AGENT_TOKEN` | An orchestrator injects the environment |
| `--token sva_...` | Opt-in inline flag in a shell you control; clear history afterwards |

```bash
Secrets connect cursor
# Agent token (input hidden):
```

The token is never echoed, written to logs, or included in error messages. When
an agent runs the command, use the hidden prompt so the token never enters the
model transcript. Do not paste the token into a chat, a prompt, or a command
line that an agent can read.

## Scopes and overrides

```bash
Secrets connect claude --scope project
Secrets connect cursor --path /custom/mcp.json
Secrets connect codex --print
```

- `--scope user` (default) writes the user-level config.
- `--scope project` writes a repository-local config where the harness supports
  one (`opencode`, `claude`, `cursor`, `antigravity`/`agy`, `codex`, `freebuff`,
  `qwen`, `vscode`/`copilot`, `zed`). Inside a Git repository, BaseVault
  automatically appends newly written project-scope files to `.git/info/exclude`
  (Git's local-only ignore file, which keeps private configs untracked without
  dirtying your tracked `.gitignore`) if not already ignored (and prints a
  notice); Windsurf, Cline, and Roo are user-only.
- `--path` overrides the resolved file. It accepts `~` expansion.
- `--print` writes nothing; it prints the snippet for the selected harness
  with `<PASTE_YOUR_SVA_TOKEN_HERE>` (even if `SECRETS_AGENT_TOKEN` is set),
  unless `--with-token` is explicitly passed.
- `--format json|toml|yaml` applies to `--print` for generic clients.
- `--no-verify` skips the post-write MCP handshake.

If verification fails, the previous file is restored and the command exits 1.

## OpenCode

```bash
Secrets connect opencode
```

- User: `~/.config/opencode/opencode.json` (honors `XDG_CONFIG_HOME`)
- Project: `./opencode.json`
- Detects 1.x `mcp.<name>` versus 2.x `mcp.servers.<name>` from
  `opencode --version`, then from the file shape.
- OpenCode 2.x expects `type: "local"`, a command array, `environment`, and
  `enabled`.

OpenCode `.jsonc` files are not rewritten because a JSON round-trip would drop
comments. If your config is JSONC, run:

```bash
Secrets connect opencode --print
```

and paste the printed `mcp.servers.secrets` block into the file.

Manual 2.x entry:

```json
{
  "mcp": {
    "servers": {
      "secrets": {
        "type": "local",
        "command": ["/usr/bin/node", "/home/you/.local/share/secrets-manager/src/mcp.mjs"],
        "environment": { "SECRETS_AGENT_TOKEN": "sva_..." },
        "enabled": true
      }
    }
  }
}
```

## Claude Code

```bash
Secrets connect claude
```

- User: `~/.claude.json`
- Project: `./.mcp.json`
- Merges `mcpServers.secrets` directly and preserves unrelated top-level keys
  such as onboarding state.

The command deliberately does not shell out to `claude mcp add`: the token would
appear in the process argument list. The file is written atomically instead.

```json
{
  "mcpServers": {
    "secrets": {
      "type": "stdio",
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## Cursor

```bash
Secrets connect cursor
```

- User: `~/.cursor/mcp.json`
- Project: `./.cursor/mcp.json`

```json
{
  "mcpServers": {
    "secrets": {
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## Antigravity (agy)

```bash
Secrets connect antigravity
# or use the short alias:
Secrets connect agy
```

- User: `~/.gemini/config/mcp_config.json` (if that file does not exist and the
  legacy `~/.gemini/antigravity/mcp_config.json` already exists, the legacy file
  is updated instead)
- Project: `./.agents/mcp_config.json`
- Uses the standard `mcpServers` JSON merge with mode `0600`, timestamped
  backup, and MCP handshake verification.

```json
{
  "mcpServers": {
    "secrets": {
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## Windsurf

```bash
Secrets connect windsurf
```

- User only: `~/.codeium/windsurf/mcp_config.json`
- Uses the same `mcpServers` shape as Cursor.

## Cline and Roo Code

```bash
Secrets connect cline
Secrets connect roo
```

These VS Code extensions keep MCP settings in editor global storage:

| Extension | Settings path |
| --- | --- |
| Cline | `<globalStorage>/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| Roo Code | `<globalStorage>/rooveterinaryinc.roo-cline/settings/mcp_settings.json` |

`<globalStorage>` is:

- Linux: `~/.config/Code/User/globalStorage` (also Code - Insiders, VSCodium)
- macOS: `~/Library/Application Support/Code/User/globalStorage`
- Windows: `%APPDATA%/Code/User/globalStorage`

If no settings file exists, the command refuses to invent one. Install the
extension first, or pass `--path <file>`.

## Codex CLI

```bash
Secrets connect codex
```

- User: `~/.codex/config.toml`
- Project: `./.codex/config.toml`
- Replaces only the `[mcp_servers.secrets]` table. Other tables, profiles, and
  comments outside that table are preserved, and repeated runs are idempotent.

```toml
[mcp_servers.secrets]
command = "/usr/bin/node"
args = ["/home/you/.local/share/secrets-manager/src/mcp.mjs"]
env = { SECRETS_AGENT_TOKEN = "sva_..." }
```

## Freebuff

```bash
Secrets connect freebuff
```

- User: `~/.agents/mcp.json`
- Project: `./.agents/mcp.json`
- Merges `mcpServers.secrets` with `command`, `args`, and `env`, mode `0600`, a
  timestamped backup, and MCP handshake verification.

```json
{
  "mcpServers": {
    "secrets": {
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## Qwen Code

```bash
Secrets connect qwen
```

- User: `~/.qwen/settings.json`
- Project: `./.qwen/settings.json`
- Merges `mcpServers.secrets` and keeps unrelated settings.

```json
{
  "mcpServers": {
    "secrets": {
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## VS Code and GitHub Copilot (copilot)

```bash
Secrets connect vscode
# or use the short alias:
Secrets connect copilot
```

- User: `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json` when
  `COPILOT_HOME` is not set
- Project: `./.mcp.json`
- Writes `type: "stdio"` with `command`, `args`, and `env`.

```json
{
  "mcpServers": {
    "secrets": {
      "type": "stdio",
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

## Zed

```bash
Secrets connect zed
```

- User: `~/.config/zed/settings.json` (honors `XDG_CONFIG_HOME`)
- Project: `./.zed/settings.json`
- Writes `context_servers.secrets` with `command`, `args`, and `env`.

```json
{
  "context_servers": {
    "secrets": {
      "command": "/usr/bin/node",
      "args": ["/home/you/.local/share/secrets-manager/src/mcp.mjs"],
      "env": { "SECRETS_AGENT_TOKEN": "sva_..." }
    }
  }
}
```

Zed settings are JSONC and usually contain comments. A JSON round-trip would drop
them, so the command refuses to overwrite a file that is not strict JSON:

```text
Error: /home/you/.config/zed/settings.json is JSONC or invalid JSON.
```

In that case run `Secrets connect zed --print` and paste the
`context_servers.secrets` block into the file.

## Generic clients

```bash
Secrets connect generic --print --format json
Secrets connect generic --print --format toml
Secrets connect generic --print --format yaml
```

Without a token source the snippet contains `<PASTE_YOUR_SVA_TOKEN_HERE>`.
Print mode never creates or modifies files.

For a custom JSON or TOML configuration file, pass `--path <file>` to merge
safely with mode `0600`, backup, and MCP handshake verification:

```bash
Secrets connect generic --path /path/to/mcp_config.json
Secrets connect generic --path /path/to/config.toml
```

YAML files are not merged automatically (use `--print --format yaml` and paste
so comments and anchors are preserved). Goose and other YAML-based clients use
this print-only path:

```bash
Secrets connect generic --print --format yaml
```

The repository root also contains `mcp.json`, a portable template that assumes
`Secrets` is on `PATH`:

```json
{
  "mcpServers": {
    "secrets": {
      "command": "Secrets",
      "args": ["mcp"],
      "env": { "SECRETS_AGENT_TOKEN": "<PASTE_YOUR_SVA_TOKEN_HERE>" }
    }
  }
}
```

GUI clients often do not inherit your shell `PATH`; prefer
`Secrets connect <harness>`, which writes absolute paths.

## Verifying and rolling back

After a successful write the command starts the MCP server, performs an
`initialize` request, and checks that `tools/list` advertises the expected tools.
A failure restores the previous file.

```bash
Secrets connect cursor --print     # inspect first
Secrets connect cursor             # write + verify
```

Backups are named `<file>.bak-<UTC timestamp>-<pid>` with mode `0600` (owner
read/write only). To roll back, stop the client, move the backup over the config
file, and restart. More fixes: [Common Errors & Instant Fixes](QUICKSTART.md#common-errors--instant-fixes).

Then ask the client to call `vault_status`. A connected server returns the vault
state; a locked vault returns `locked: true`, which only the human can clear in
the browser.

## Uninstalling a server

Remove the `secrets` entry from the harness config, or restore the timestamped
backup. Revoke the agent token in the UI so it cannot be reused. Uninstalling the
app does not delete the vault; remove the state directory separately if you
intend to destroy it.
