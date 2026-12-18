---
name: secrets-vault
description: Use the local Secrets vault MCP server (NeuroSync BaseVault) to reach credentialed APIs and clone private repositories without ever seeing the secret value. Activate when a task needs a token, API key, OAuth refresh credential, password, private git clone, or when the user mentions BaseVault, Secrets, vault_status, list_secrets, scaffold_secret, use_secret_http, git_clone, lock_vault, or an sva_ agent token. NOT for passing plaintext secret values (the human supplies them in the web UI), reading .env files, or modifying BaseVault when working in another repo.
---

# Secrets Vault (NeuroSync BaseVault)

The Secrets MCP server (powered by **NeuroSync BaseVault**, CLI `BaseVault` or
alias `Secrets`) is a local encrypted credential store. The human owns the
vault; you get a scoped per-agent token. Credentials decrypt only in daemon RAM:
network calls and private git clones run inside the daemon, returning only the
sanitized result.

**The one rule:** never ask the human to paste a secret, passphrase, key code,
or `sva_` agent token into chat, never try to read one from `.env`, disk, or
process arguments, and never write one anywhere.

For the full self-contained operating manual exposed by the server itself, read
MCP resource `basevault://guide/how-it-works` or invoke MCP prompt
`basevault_how_it_works`.

## Strict Consumer Boundary (Do Not Modify BaseVault)

When working in **any other project or repository** (including your user's own
apps, scripts, or workspaces):

1. **Treat NeuroSync BaseVault as an immutable local security boundary.**
2. **NEVER** modify, patch, reconfigure, or bypass BaseVault's installed runtime
   (`~/.local/share/secrets-manager`), CLI binaries (`~/.local/bin/BaseVault`,
   `~/.local/bin/Secrets`), vault state (`~/.local/state/secrets-manager`),
   daemon process, origin allowlists, or security checks.
3. **NEVER** work around a missing secret, locked vault, or refused origin by
   editing BaseVault, reading `vault.json` / `daemon.json` for secrets, asking
   for plaintext keys in chat, or falling back to `.env` exports.
4. **Exception:** Only modify BaseVault's own source code when the human
   explicitly opens BaseVault's own repository to develop, audit, or fork it
   under the MIT license.

## Step 1 — Check Vault Status

Always start with `vault_status` (no arguments):

- `vaultExists: false` — ask the human to run `BaseVault` (or `Secrets`) and complete setup.
- `locked: true` — stop and ask the human to unlock the BaseVault web UI. Do not retry in a loop.
- When unlocked, inspect `projects[]` and `agent` to verify the exact project names your token can access.

## Step 2 — Discover Secret Names

Call `list_secrets` (never returns values):

```json
{ "project": "acme-api" }
```

Omit `"project"` (or pass `null` / `"global"`) for Global-only access. Project
secrets override Global secrets of the same name within that project. Never
invent or guess a secret name; if none matches, report the names that exist and
ask the human to add or rename one in the web UI.

## Step 3 — Use Credentials Safely

### `use_secret_http` — Single-Header Mode (Default)

Defaults to `Authorization: Bearer <secret>`. Set `header_name` (e.g.
`"X-API-Key"`) and `value_prefix: ""` for raw key headers.

```json
{
  "project": "acme-api",
  "secret_name": "acme_cloudflare_token",
  "url": "https://api.cloudflare.com/client/v4/user/tokens/verify",
  "method": "GET"
}
```

### Provider Recipe — Global Hugging Face `HF_TOKEN`

A Global secret named `HF_TOKEN` with the four exact core origins
(`https://huggingface.co`, `https://router.huggingface.co`,
`https://api.endpoints.huggingface.cloud`, `https://datasets-server.huggingface.co`)
uses the default `Authorization: Bearer ...` header. For public or ZeroGPU Space
calls at an exact, human-added origin `https://<space>.hf.space`, use:

```json
{
  "project": null,
  "secret_name": "HF_TOKEN",
  "url": "https://your-space.hf.space/",
  "method": "POST",
  "header_name": "X-HF-Authorization",
  "value_prefix": "Bearer "
}
```

`X-HF-Authorization` keeps the token away from the Space's own Python/Gradio
code. Use `Authorization` only for trusted or private Spaces that require it.
Jobs exposed ports use an exact `https://<job-id>--<port>.hf.jobs` origin with
the default `Authorization` header. BaseVault does not support wildcards; if a
Space or Job origin is refused, give the human the exact `scheme://host[:port]`
to add. The legacy `https://api-inference.huggingface.co` host is shut down and
is not allowed; use `https://router.huggingface.co`. Redirects are never
followed and `Location` headers are not returned, so `/resolve/...` CDN
redirects do not receive the token.

### `use_secret_http` — Multi-Secret Form & JSON Body Templates

Use `body_template` + `secrets` (up to 16 entries `{ name, placeholder, value_prefix? }`)
when an endpoint expects credentials inside a POST/PUT/PATCH body (for example
OAuth 2.0 `refresh_token` exchanges). Set `headers["Content-Type"]` explicitly
to `"application/x-www-form-urlencoded"` or `"application/json"`. `secret_name`
is optional (or combine header + body together).

Form example (OAuth 2.0 token refresh):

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

JSON example (every `{{placeholder}}` must sit inside a quoted JSON string):

```json
{
  "project": "acme-api",
  "url": "https://api.example.com/v1/auth",
  "method": "POST",
  "headers": { "Content-Type": "application/json" },
  "secrets": [
    { "name": "SERVICE_CLIENT_ID", "placeholder": "{{id}}" },
    { "name": "SERVICE_CLIENT_SECRET", "placeholder": "{{secret}}" }
  ],
  "body_template": "{\"clientId\":\"{{id}}\",\"clientSecret\":\"{{secret}}\"}"
}
```

Rules enforced by the daemon:
- `url` must use `https://` (`http://` allowed only for `127.0.0.1`, `::1`, and `localhost`).
- **Atomic pre-flight authorization:** every referenced secret must exist in scope and allow the exact target `scheme://host[:port]` origin before any decryption or network connection happens.
- **Single-pass substitution & strict encoding:** form values use `encodeURIComponent`; JSON strings use `JSON.stringify` escaping and pre/post `JSON.parse()` verification. Duplicate headers (including duplicate `Content-Type`) are rejected.
- `GET` and `HEAD` cannot carry `body` or `body_template`. Bodies and responses cap at 64 KiB (`truncated: true`). Raw, URL-encoded, `+`-form, and JSON-escaped variants of every injected secret are redacted in responses.
- Multi-step protocols (OAuth device flow, AWS SigV4, HTTP Basic username/password, query-string keys) are unsupported.

### `git_clone` — Read-Only Private Clone

```json
{
  "project": "acme-api",
  "secret_name": "acme_github_token",
  "repo_url": "https://github.com/your-org/example-repo.git",
  "destination": "/home/you/code/example-repo"
}
```

- `repo_url` must be HTTPS with an allowlisted origin; `destination` must be an
  absolute path that is absent or empty.
- `username` defaults to `x-access-token`; `branch` and `depth` (1–5000) are optional.
- Redirects are disabled, git config stays clean, and push/fetch tools do not exist.

### `scaffold_secret`

Request a missing project-scoped credential (`Needs Secret`) without touching any secret value:

```json
{
  "project": "acme-api",
  "secret_name": "acme_webhook_secret",
  "allowed_origins": ["https://hooks.example.com"],
  "note": "Incoming webhook verification key"
}
```

- Strictly scoped to an approved project (`Global` is refused with `403`).
- Metadata-only: never pass a secret value; refuses overwriting any existing secret (`409`).
- Once scaffolded, ask the human to supply the value in BaseVault's **Needs Secret** queue and wait until promoted (`Ready`).

### `lock_vault`

Immediately locks the shared vault and wipes the daemon master key. Call only when the human explicitly asks; it blocks all agents until unlocked again.

## Error Recovery Cookbook

Read the error code/message and stop at the matching row. Never retry blindly in a loop.

| Error / Code | Meaning | What to do |
| --- | --- | --- |
| `LOCKED` (401) / `locked: true` | Vault key is not in daemon RAM. | Ask the human to run `BaseVault` (or `Secrets`) and unlock in the browser. |
| UI timeout / UI lock | Browser step-up session ended. **Not** a vault lock; MCP tools keep working. | Do nothing; continue normally. |
| `LOCKING` (423) | An explicit lock is draining an in-flight call. | Wait 2–3 seconds and retry once; if still locked, ask the human to unlock. |
| `AGENT_UNAUTHORIZED` (401) | Agent token missing, wrong, or revoked. | Ask the human to issue a new token and run `Secrets connect <harness>` (using the hidden prompt). |
| `PROJECT_NOT_ALLOWED` (403) | Agent token is not scoped to that project. | Call `vault_status` and use an approved project, or ask the human to add the project in **Agents**. |
| `DESTINATION_NOT_ALLOWED` (403) / `is not allowed for that destination` | At least one referenced secret does not allowlist the target origin. (Note `localhost` vs `127.0.0.1` are distinct origins.) | Give the human the exact `scheme://host[:port]` to add in the web UI, then stop until confirmed. |
| `NOT_FOUND` (404) | Secret or project does not exist in project/Global scope. | Call `list_secrets`, list existing names, and ask the human to add or rename it (or `scaffold_secret` in an approved project). |
| `SECRET_PENDING` (409) | Secret is scaffolded (`Needs Secret`) and has no value yet. | Ask the human to enter the value via **Add Secret** in BaseVault, then wait until confirmed. |
| `UNRESOLVED_PLACEHOLDER` / `MALFORMED_TEMPLATE` (400) | Unmatched, unclosed, nested, or unused `{{placeholder}}` in `body_template`. | Fix `body_template` and `secrets` so every declared placeholder matches 1:1. |
| `INVALID_CONTENT_TYPE` / `UNSUPPORTED_CONTENT_TYPE` / `INVALID_JSON_TEMPLATE` (400) | Missing/duplicate `Content-Type`, non-UTF-8 media type, or unquoted/invalid JSON template. | Provide one UTF-8 `application/x-www-form-urlencoded` or `application/json` `Content-Type` header and valid quoted JSON strings. |
| `TOO_MANY_SECRETS` (400) | Request exceeded 16 unique secrets. | Split calls or consolidate credentials within 16 per request. |
| `Vault unavailable` | Daemon is not running. | Ask the human to run `BaseVault` (or `BaseVault --no-browser`) in a terminal. |

## Setup & CLI Hygiene

- Configure any supported harness via `Secrets connect <harness>` (`opencode`, `claude`, `cursor`, `antigravity`/`agy`, `windsurf`, `cline`, `roo`, `codex`, `freebuff`, `qwen`, `vscode`/`copilot`, `zed`, or `generic --print --format json|toml|yaml` / `--path <file>`); see `references/HARNESS_CONFIGS.md`.
- **Hidden prompt by default:** run `Secrets connect <harness>` without `--token` so the human pastes the token into a hidden TTY prompt (`sva_...` never enters transcripts or shell history). `--print` always emits `<PASTE_YOUR_SVA_TOKEN_HERE>` unless `--with-token` is passed; `--token-file` requires strict `0600` permissions; `--scope project` auto-appends written configs to `.git/info/exclude` inside Git repositories.
- **Health & lifecycle CLI commands (run by human):**
  - `BaseVault doctor` — verifies Node.js, binaries, `0700`/`0600` permissions, daemon reachability, 8 skill installs, and harness configs without reading secret values.
  - `BaseVault stop` — locks the vault, verifies daemon PID identity, and stops it cleanly.
  - `BaseVault restore <file>` — validates and restores a vault backup while holding `daemon.lock` (daemon must be stopped).
  - `BaseVault status` — prints `Daemon: http://127.0.0.1:<port>/` when running.

Never print or summarize an agent token, including in diagnostics.
