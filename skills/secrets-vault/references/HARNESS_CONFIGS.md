# Harness configurations

`Secrets connect <harness>` writes the client configuration for you. It merges
into the existing file, preserves unrelated servers and keys, writes `0600`, and
keeps a timestamped backup next to the file. Run `Secrets connect --list` to see
the resolved paths on this machine.

Install the CLI first with `./install.sh`. The command is linked at
`~/.local/bin/Secrets`; the app tree lives at
`~/.local/share/secrets-manager` (or `$XDG_DATA_HOME/secrets-manager`).

## Token input

Every harness accepts the same token options:

```bash
Secrets connect cursor                 # hidden TTY prompt (default & safest; stays out of shell history)
Secrets connect cursor --token-file ~/.config/secrets/token   # requires strict 0600 (owner-only)
SECRETS_AGENT_TOKEN=sva_... Secrets connect cursor            # inherited from orchestrator env
# Only when opted into in a shell you control:
Secrets connect cursor --token sva_...
```

Use `--scope project` for repositories that should carry their own config
(when run inside a Git repository, BaseVault automatically adds the target file
to `.git/info/exclude` if not already ignored and prints a notice), and
`--print` to emit a redacted `<PASTE_YOUR_SVA_TOKEN_HERE>` snippet instead of
writing a file (add `--with-token` to `--print` only if you explicitly want the
live token printed). `--token-file` requires strict `0600` permissions (zero
group or world bits). `--no-verify` skips the post-write MCP handshake;
verification is on by default.

## Consumer boundary

When using BaseVault from another repository or project, never modify
BaseVault's installed runtime, state files (`vault.json`, `daemon.json`), daemon
process, or harness security checks—if a credential or origin is missing, ask
the human to update it in the BaseVault web UI or issue a scoped token.

## OpenCode

```bash
Secrets connect opencode
```

- User: `~/.config/opencode/opencode.json`
- Project: `./opencode.json`
- Detects 1.x `mcp.<name>` versus 2.x `mcp.servers.<name>` from
  `opencode --version`, falling back to the file shape.
- `.jsonc` files are not rewritten because comments would be lost. Use
  `Secrets connect opencode --print` and paste the snippet.

OpenCode 2.x entry:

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
- Merges `mcpServers.secrets` directly; unrelated top-level keys survive.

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
# or:
Secrets connect agy
```

- User: `~/.gemini/config/mcp_config.json` (falls back to existing legacy
  `~/.gemini/antigravity/mcp_config.json` when `config/mcp_config.json` does
  not exist)
- Project: `./.agents/mcp_config.json`
- Uses standard `mcpServers.secrets` JSON merge with mode `0600` and backup.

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
- Expects `mcpServers.secrets` with `command`, `args`, and `env`.

## Cline and Roo Code

```bash
Secrets connect cline
Secrets connect roo
```

Both are VS Code extensions that keep MCP settings in the editor's global
storage:

- Cline: `<globalStorage>/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`
- Roo Code: `<globalStorage>/rooveterinaryinc.roo-cline/settings/mcp_settings.json`

`<globalStorage>` is under `~/.config/Code/User/globalStorage` on Linux,
`~/Library/Application Support/Code/User/globalStorage` on macOS, and
`%APPDATA%/Code/User/globalStorage` on Windows. Code - Insiders and VSCodium are
probed too. The command refuses to guess when no settings file exists; pass
`--path <file>` after installing the extension.

## Codex CLI

```bash
Secrets connect codex
```

- User: `~/.codex/config.toml`
- Project: `./.codex/config.toml`
- Replaces only the `[mcp_servers.secrets]` table and keeps every other table.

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
- Standard `mcpServers.secrets` merge. Freebuff also reads the skill from
  `~/.agents/skills/secrets-vault`.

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
- Standard `mcpServers.secrets` merge; unrelated settings are preserved.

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
# or:
Secrets connect copilot
```

- User: `$COPILOT_HOME/mcp-config.json` (fallback
  `~/.copilot/mcp-config.json` when `COPILOT_HOME` is unset)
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
- Zed settings are JSONC and usually contain comments. When the existing file
  is not strict JSON, the command refuses to overwrite it. Run
  `Secrets connect zed --print` and paste the block instead.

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

## Generic clients

```bash
Secrets connect generic --print --format json
Secrets connect generic --print --format toml
Secrets connect generic --print --format yaml
Secrets connect generic --path /path/to/mcp_config.json
Secrets connect generic --path /path/to/config.toml
```

`--print` always emits `<PASTE_YOUR_SVA_TOKEN_HERE>` by default (even when
`SECRETS_AGENT_TOKEN` is set); pass `--with-token` alongside a token source
only when you explicitly want the live token in the printed snippet. Print mode
never creates files. Passing `--path <file>` merges JSON or TOML files with
mode `0600` and backup (YAML stays print-only).

Goose and other clients that read YAML use the print-only path:

```bash
Secrets connect generic --print --format yaml
```

Paste the result into the client's MCP config, then restart it.

## Manual verification

```bash
Secrets connect --list          # supported harnesses and paths
Secrets connect cursor --print  # inspect the exact entry first
```

After writing, restart the client and ask it to call `vault_status`. A connected
server returns the vault state. If the client reports a missing command, use an
absolute path to `node` (the installer writes one automatically).
