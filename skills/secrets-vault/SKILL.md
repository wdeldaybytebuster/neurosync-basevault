---
name: secrets-vault
description: Use the local Secrets vault MCP server to reach credentialed APIs and clone private repositories without ever seeing the secret value. Activate when a task needs a token, API key, password, private git clone, or when the user mentions Secrets, vault_status, list_secrets, use_secret_http, git_clone, or an sva_ agent token. NOT for storing new secrets (the human does that in the web UI), general shell work, or reading .env files.
---

# Secrets vault (NeuroSync BaseVault)

The Secrets MCP server (powered by **NeuroSync BaseVault**, CLI `BaseVault` or
alias `Secrets`) is a local encrypted credential store. The human owns the
vault; you get a per-agent token. Credentials stay in the daemon: calls are
proxied to the network and only the HTTP/git result comes back.

**The one rule:** never ask the human to paste a secret into chat, never try to
read one from a file, environment variable, or command line, and never write one
anywhere. If a tool reports a missing or refused secret, say which name and
origin the human needs to allowlist and stop.

## First call

`vault_status` with no arguments. It returns:

- `vaultExists` — if false, the human must run `Secrets` and complete setup.
- `locked` — if true, the human must unlock the Secrets UI. Do not retry in a loop.
- `methods`, `projects`, `uiIdleMs`, `inFlight`, `locking`, `agent`.

## Discovering credentials

`list_secrets` returns names and scopes, never values.

```json
{ "project": "acme-api" }
```

Omit `project` for Global-only access. A project secret is only visible when you
name its project; the response tells you the exact case-sensitive names.

## Using a credential over HTTP

`use_secret_http` makes one request and returns status, headers, and body. It does
not return the credential.

```json
{
  "project": "acme-api",
  "secret_name": "acme_cloudflare_token",
  "url": "https://api.cloudflare.com/client/v4/user/tokens/verify",
  "method": "GET"
}
```

- `url` must be https, except loopback (`127.0.0.1`, `::1`, `localhost`).
- The secret is only sent to origins on its allowlist. A refusal means the human
  must add that exact scheme + host + port in the UI.
- `header_name` defaults to `Authorization`; `value_prefix` defaults to `Bearer `.
  Set `value_prefix` to `""` for raw keys and use `header_name` for headers such
  as `X-API-Key`.
- For multi-secret form or JSON bodies (such as OAuth 2.0 `refresh_token` flows),
  omit `secret_name` (or combine both) and supply `body_template` + `secrets`
  (up to 16 entries `{ name, placeholder, value_prefix? }`) along with an
  explicit `headers["Content-Type"]` of `"application/x-www-form-urlencoded"` or
  `"application/json"`. Every secret referenced must allow the target origin.
- Extra `headers` are allowed (no duplicate header names); the secret header is
  set last and wins.
- GET/HEAD cannot carry `body` or `body_template`. Bodies are capped at 64 KiB,
  and responses over 64 KiB come back truncated. Raw and URL/JSON-encoded
  variants of every injected secret are redacted from responses.
- One request per call. Multi-step protocols (OAuth device flow, AWS SigV4,
  HTTP Basic username/password) are not supported. Ask the human for a
  header-based token or stored OAuth credentials instead.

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

## Cloning a private repository

```json
{
  "project": "acme-api",
  "secret_name": "acme_github_token",
  "repo_url": "https://github.com/your-org/example-repo.git",
  "destination": "/home/you/code/example-repo"
}
```

- `destination` must be absolute and absent or empty.
- `username` defaults to `x-access-token`, which GitHub accepts for personal and
  installation tokens.
- `branch` and `depth` (1-5000) are optional.
- The vault runs git itself, so the token never enters your context, git config,
  or disk. Clone only; push and fetch are not available.

## Locking

`lock_vault` immediately locks the shared vault and wipes the in-memory key. Use
it only when the human asks; it stops every agent until the next unlock.

## Error recovery

Read the error string or code and stop at the table row. Do not retry in a loop.

| Error | Meaning | What to do |
| --- | --- | --- |
| `LOCKED` (401) | The vault key is wiped. Every agent is blocked. | Ask the human to run `BaseVault` (or `Secrets`) and unlock. Retry only after they confirm. |
| UI lock or UI timeout | The browser step-up ended. This is **not** a vault lock, so agent calls keep working. | Do nothing. Never ask for a vault unlock because of a UI timeout. |
| `LOCKING` (423) | An explicit lock is draining one in-flight call. | Wait two or three seconds, then retry once. If it still fails, ask the human to unlock. |
| `AGENT_UNAUTHORIZED` (401) | The agent token is missing, wrong, or revoked. | Ask the human to issue a new token and run `Secrets connect <harness>` again. Never ask for the token value. |
| `PROJECT_NOT_ALLOWED` (403) | The token is not scoped to that project. | Call `vault_status` and use a listed project, or ask the human to add the project to the agent. |
| `STEP_UP_REQUIRED` (401) | A browser step-up expired. The MCP surface never returns this code. | Only applies to the human in the web UI: confirm the credential there. |
| Origin refused (403, message says "is not allowed for that destination") | The secret's allowlist does not include that exact origin. | Give the human the exact `scheme://host[:port]` to add for that secret, then stop. |

## Setup and troubleshooting

The human configures a harness with `Secrets connect <harness>` (`opencode`,
`claude`, `cursor`, `antigravity` / alias `agy`, `windsurf`, `cline`, `roo`,
`codex`, `freebuff`, `qwen`, `vscode` / alias `copilot`, `zed`, or
`generic --print --format json|toml|yaml` / `--path <file>`); see
`references/HARNESS_CONFIGS.md`. If the MCP server is not connected:

1. Confirm the client lists a `secrets` server.
2. Confirm the agent token is valid and not revoked in the UI.
3. Confirm the vault is unlocked (if a browser tab did not open automatically,
   `Secrets status` prints the exact `http://127.0.0.1:<port>/` URL).
4. For an origin refusal, give the human the precise origin to allowlist.

Never print the agent token, including in error summaries.
