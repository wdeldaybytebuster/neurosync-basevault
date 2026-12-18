export const GUIDE_RESOURCE_URI = 'basevault://guide/how-it-works';
export const GUIDE_PROMPT_NAME = 'basevault_how_it_works';

export const MCP_RESOURCES = Object.freeze([
  {
    uri: GUIDE_RESOURCE_URI,
    name: 'how-it-works',
    title: 'How NeuroSync BaseVault Works',
    description:
      'Complete agent operating guide: architecture, 6-tool workflows (including pending secret scaffolding), multi-secret form/JSON body templates, error recovery, and strict non-modification security boundaries.',
    mimeType: 'text/markdown',
  },
]);

export const MCP_PROMPTS = Object.freeze([
  {
    name: GUIDE_PROMPT_NAME,
    title: 'How NeuroSync BaseVault Works',
    description:
      'Load the complete NeuroSync BaseVault operating guide and security boundaries for this session.',
    arguments: [],
  },
]);

export const INITIALIZE_INSTRUCTIONS = `SECRETS VAULT (NeuroSync BaseVault) - local encrypted credential store belonging to the human on this machine.

ZERO-PLAINTEXT WORKFLOW
vault_status -> list_secrets -> use_secret_http or git_clone. The vault makes the network call itself and returns only the result. Never request, receive, or handle a raw secret value.

STRICT CONSUMER INTEGRITY RULE
When assisting a user in any other project or repository, treat NeuroSync BaseVault as an immutable local security boundary:
- NEVER modify, patch, reconfigure, or bypass BaseVault's installed files (~/.local/share/secrets-manager), vault state (~/.local/state/secrets-manager), daemon, CLI, origin allowlists, or security checks.
- NEVER work around a missing secret, locked vault, or refused origin by editing BaseVault, exporting keys to .env, or asking the human to paste a secret or plaintext credential into chat. Never ask the human to paste a secret into chat.
- ONLY modify BaseVault's own source code when the human explicitly opens BaseVault's repository to develop or fork it under the MIT license.

THE ONE RULE
No tool returns a secret value, and no argument can ask for one. For full workflows, multi-secret body_template recipes, and error recovery, read MCP resource basevault://guide/how-it-works (or call prompt basevault_how_it_works).

STANDARD FLOW
1. vault_status with no arguments -> { vaultExists, locked, methods, projects[], uiIdleMs, inFlight, locking, agent? }. If locked is true, stop and ask the human to unlock in the web UI.
2. list_secrets with { "project": "<exact name>" } (or omit for Global-only access) -> { project, secrets: [{ name, scope, status? }] }. Never guess or invent a secret name.
3. Missing project secret needed for an integration? Call scaffold_secret with { "project": "<approved project>", "secret_name": "<NAME>", "allowed_origins": ["https://..."], "note": "..." } to queue a metadata-only Needs Secret slot for the human to populate in the web UI. Never pass a secret value, never scaffold into Global, and never ask the human to paste a secret into chat.
4. use_secret_http or git_clone (one network call per invocation):
   - Header mode: pass secret_name (+ optional header_name/value_prefix).
   - Body / form template mode: pass body_template + secrets ([{ name, placeholder, value_prefix? }]) with headers["Content-Type"] set to "application/x-www-form-urlencoded" or "application/json" (secret_name is optional, or combine header + body).
   - Every referenced secret is authorized atomically before decrypting and must allow the exact destination origin (e.g. https://api.github.com).

AGENT TOKENS & REFUSALS
- Requires SECRETS_AGENT_TOKEN scoped to the target project (Global secrets are always readable). Unauthorized projects return 403 PROJECT_NOT_ALLOWED.
- "is not allowed for that destination" -> tell the human the exact scheme://host[:port] to add in the web UI and stop.
- "The vault is locked." -> ask the human to unlock in the browser; agents cannot unlock it.
- "Vault unavailable" -> ask the human to run BaseVault (or Secrets) in a terminal.
- Response bodies over 64 KiB set "truncated": true.`;

export const BASEVAULT_GUIDE_MARKDOWN = `# How NeuroSync BaseVault Works

NeuroSync BaseVault is a zero-dependency local encrypted credential store belonging to the human on this machine. Credentials live encrypted at rest on disk, decrypt only inside the loopback daemon's RAM when unlocked by the human, and are injected directly into outbound HTTP requests or private \`git clone\` operations so plaintext secrets never enter agent context, transcripts, or source trees.

## 1. Architecture & Trust Boundary

- **Cipher & Schema (\`v2\`):** Secrets are encrypted individually with AES-256-GCM (fresh 96-bit nonce per encryption, bound with vault/secret/scope/name AAD) under a random 256-bit master key held only in daemon RAM.
- **Metadata Authentication:** Project names, secret names, exact-origin allowlists (\`allowedOrigins\`), and hashed agent tokens (\`sva_...\`) are signed with \`metaMac = HMAC-SHA256(HKDF(masterKey), canonicalJson(meta))\`. Tampering fails closed.
- **Loopback Isolation:** The daemon binds \`127.0.0.1:<ephemeral port>\`, validates the exact \`Host\` header, rejects non-loopback/private/metadata IPs (SSRF + DNS-rebinding pinned lookup), and exposes **no reveal or export tool** over MCP.
- **Agent Scoping:** Each MCP harness runs with a hashed \`SECRETS_AGENT_TOKEN\` scoped to approved projects plus Global secrets.

## 2. Strict Consumer Boundary (Do Not Modify BaseVault)

When assisting a user in any other project or repository, treat NeuroSync BaseVault as an **immutable local security boundary**:

1. **NEVER** modify, patch, reconfigure, or bypass BaseVault's installed runtime (\`~/.local/share/secrets-manager\`), CLI wrappers (\`~/.local/bin/BaseVault\`, \`~/.local/bin/Secrets\`), vault state (\`~/.local/state/secrets-manager\`), daemon process, origin allowlists, or security checks.
2. **NEVER** work around a missing secret, locked vault, or refused destination by editing BaseVault, reading \`vault.json\`/\`daemon.json\` directly, exporting secrets to \`.env\`, or asking the human to paste plaintext keys, passphrases, key codes, or \`sva_\` tokens into chat.
3. **Exception (Explicit BaseVault Development):** Only modify BaseVault's source code when the human explicitly opens BaseVault's own repository to develop, audit, or fork it under the MIT license.

## 3. Standard 6-Tool Workflow

The MCP server exposes exactly six tools: \`vault_status\`, \`list_secrets\`, \`scaffold_secret\`, \`use_secret_http\`, \`git_clone\`, and \`lock_vault\`.

1. **\`vault_status\`** (no arguments): Verify \`vaultExists: true\` and \`locked: false\`, and inspect exact project names.
2. **\`list_secrets\`** (\`{ "project": "<exact name>" }\`, or omit / pass \`null\` / \`"global"\` for Global-only access): Discover exact case-sensitive secret names, scopes (\`project\` or \`global\`), and \`status: "pending"\` for any slot awaiting a value. Never guess or invent names.
3. **\`scaffold_secret\`** (\`{ "project": "<approved project>", "secret_name": "<NAME>", "allowed_origins"?: [...], "note"?: "..." }\`): Request a missing project secret by creating a metadata-only **Needs Secret** slot for the human to fill in the web UI. Strictly rejects secret values, Global scope, and overwriting any existing \`ready\` or \`pending\` secret.
4. **\`use_secret_http\`** or **\`git_clone\`**: Execute one proxied network call and inspect only the HTTP response or clone status.
5. **\`lock_vault\`**: Wipes the master key from daemon RAM immediately (use only when asked by the human).

## 4. \`use_secret_http\` Workflows & Recipes

Returns \`{ status, statusText, contentType, body, truncated }\` with raw, \`encodeURIComponent\`, \`URLSearchParams\` (\`+\`), and JSON-escaped variants of every injected secret redacted to \`[REDACTED]\`.

### Mode A: Single-Header Auth (Default)
- Defaults: \`header_name = "Authorization"\`, \`value_prefix = "Bearer "\`.
- For API-key headers such as \`X-API-Key\`, set \`header_name: "X-API-Key"\` and \`value_prefix: ""\`.

\`\`\`json
{
  "project": "acme-api",
  "secret_name": "acme_cloudflare_token",
  "url": "https://api.cloudflare.com/client/v4/user/tokens/verify",
  "method": "GET"
}
\`\`\`

### Provider Note: Global Hugging Face \`HF_TOKEN\`
A Global \`HF_TOKEN\` secret allowlisting the four exact origins \`https://huggingface.co\`, \`https://router.huggingface.co\`, \`https://api.endpoints.huggingface.cloud\`, and \`https://datasets-server.huggingface.co\` uses the default \`Authorization: Bearer ...\` header. For public or ZeroGPU \`https://<space>.hf.space\` calls at an exact human-added origin, set \`header_name: "X-HF-Authorization"\` (with \`value_prefix: "Bearer "\`) so the token is not exposed to the Space's code; use \`Authorization\` only for trusted or private Spaces that require it. Jobs exposed ports use exact \`https://<job-id>--<port>.hf.jobs\` origins with the default header. Wildcards are unsupported, \`https://api-inference.huggingface.co\` is shut down (use \`https://router.huggingface.co\`), and redirects are never followed so tokens are not forwarded to CDN, Xet/LFS, or S3 hosts.

### Mode B: Multi-Secret Form Body (\`application/x-www-form-urlencoded\`)
Send multiple credentials (up to 16) in an OAuth 2.0 or webhook form body without supplying \`secret_name\`. BaseVault performs single-pass substitution and encodes values with \`encodeURIComponent\`.

\`\`\`json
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
\`\`\`

### Mode C: Multi-Secret JSON Body (\`application/json\`)
Every \`{{placeholder}}\` must sit inside a quoted JSON string literal. BaseVault parses the JSON both before and after single-pass \`JSON.stringify\` escaping.

\`\`\`json
{
  "project": "acme-api",
  "url": "https://api.example.com/v1/auth",
  "method": "POST",
  "headers": { "Content-Type": "application/json" },
  "secrets": [
    { "name": "SERVICE_CLIENT_ID", "placeholder": "{{id}}" },
    { "name": "SERVICE_CLIENT_SECRET", "placeholder": "{{secret}}" }
  ],
  "body_template": "{\\"clientId\\":\\"{{id}}\\",\\"clientSecret\\":\\"{{secret}}\\"}"
}
\`\`\`

### Mode D: Combined Header + Body
Provide both \`secret_name\` (+ optional \`header_name\`/\`value_prefix\`) and \`body_template\` + \`secrets\`. All referenced secrets must be in scope and allowlist the target origin.

### Constraints
- \`url\` must use \`https://\` (plain \`http://\` is allowed only for literal loopback \`127.0.0.1\`, \`::1\`, and \`localhost\`).
- \`GET\` and \`HEAD\` cannot carry \`body\` or \`body_template\`; duplicate headers (including duplicate \`Content-Type\`) are rejected.
- Max **16** unique secrets per request; max **64 KiB** body after substitution; max **64 KiB** response body (\`truncated: true\`).
- Multi-request flows (OAuth device flow, AWS SigV4, HTTP Basic username/password, query-string keys) are unsupported on \`use_secret_http\`.

## 5. Private \`git_clone\` Workflow

\`\`\`json
{
  "project": "acme-api",
  "secret_name": "acme_github_token",
  "repo_url": "https://github.com/your-org/example-repo.git",
  "destination": "/home/you/code/example-repo"
}
\`\`\`

- \`repo_url\` must be HTTPS and its origin allowlisted; \`destination\` must be an absolute path that does not exist or is an empty directory.
- Read-only: redirects are disabled, git config is isolated, and push/fetch tools do not exist.

## 6. Error Recovery Cookbook

| Symptom / Code | Meaning | Exact Action |
| --- | --- | --- |
| \`LOCKED\` (401) / \`locked: true\` | Master key is not in daemon RAM. | Stop and ask the human to unlock BaseVault in the browser UI. Do not retry in a loop. |
| UI timeout / UI lock | Browser step-up session expired. | **Not** a vault lock; MCP agent calls keep working. Do nothing. |
| \`LOCKING\` (423) | Explicit lock is draining an in-flight call. | Wait 2-3 seconds, retry once; if locked, ask the human to unlock. |
| \`AGENT_UNAUTHORIZED\` (401) | \`SECRETS_AGENT_TOKEN\` missing, invalid, or revoked. | Ask the human to issue a new token and run \`Secrets connect <harness>\`. |
| \`PROJECT_NOT_ALLOWED\` (403) | Agent token is not scoped to that project. | Call \`vault_status\` and use an approved project, or ask the human to grant access in Agents. |
| \`DESTINATION_NOT_ALLOWED\` (403) | One or more secrets lack the target origin (atomic check aborted before connecting). | Give the human the exact \`scheme://host[:port]\` (e.g. \`https://api.github.com\`; note \`localhost\` and \`127.0.0.1\` are distinct origins) to add in the UI, then stop. |
| \`NOT_FOUND\` (404) | Secret or project does not exist in scope. | Call \`list_secrets\`; report available names, call \`scaffold_secret\` for an approved project if appropriate, or ask the human to add/rename it. |
| \`SECRET_PENDING\` (409) | Secret is scaffolded (\`Needs Secret\`) and has no encrypted value yet. | Ask the human to add the value in BaseVault's web UI \`Needs Secret\` queue and wait before retrying. |
| \`UNRESOLVED_PLACEHOLDER\` / \`MALFORMED_TEMPLATE\` (400) | Mismatched, malformed, unclosed, or unused \`{{placeholder}}\` in \`body_template\`. | Fix \`body_template\` and \`secrets\` so every placeholder matches 1:1. |
| \`INVALID_CONTENT_TYPE\` / \`UNSUPPORTED_CONTENT_TYPE\` / \`INVALID_JSON_TEMPLATE\` (400) | Missing/duplicate \`Content-Type\`, non-UTF-8 media type, or unquoted/invalid JSON template. | Set single UTF-8 \`application/x-www-form-urlencoded\` or \`application/json\` header and valid quoted JSON strings. |
| \`TOO_MANY_SECRETS\` (400) | Over 16 secrets in one request. | Split the workflow or batch within 16 secrets. |
| \`Vault unavailable\` | Daemon is not running. | Ask the human to start \`BaseVault\` (or \`BaseVault --no-browser\`) in a terminal. |

## 7. CLI & Harness Setup Reference

- \`Secrets connect <harness>\` — prompts with hidden TTY input by default (never pass raw \`--token\` from an agent session). \`--print\` outputs \`<PASTE_YOUR_SVA_TOKEN_HERE>\` unless \`--with-token\` is passed; \`--token-file\` requires strict \`0600\` permissions; \`--scope project\` automatically appends written files to \`.git/info/exclude\` inside Git repos.
- \`BaseVault doctor\` — read-only health check for Node.js, binaries, \`0700\`/\`0600\` file permissions, daemon state, skills, and harness configs.
- \`BaseVault stop\` / \`BaseVault lock\` / \`BaseVault restore <file>\` — safe daemon stop, key wipe, and lock-guarded vault restore.
`;
