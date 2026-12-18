# Security model — NeuroSync BaseVault

This document states what the vault protects, how, and where the boundary ends.
It describes the implementation in this repository, not a certification.

## Assets

| Asset | Where it lives |
| --- | --- |
| Secret values | AES-256-GCM ciphertext in `vault.json`; plaintext only in daemon/browser RAM while in use |
| Master key | Daemon RAM only; wrapped copies in `vault.json` |
| Unlock credentials | Never stored; only scrypt/HKDF parameters and wrapped keys |
| Agent tokens | SHA-256 hashes inside MAC-protected metadata; full value shown once |
| MCP capability token | `daemon.json`, mode `0600` |
| Browser session | In-memory cookie + CSRF token; no server-side session file |

## Encryption at rest

- A random **256-bit master key** is generated per vault.
- Each secret is encrypted with **AES-256-GCM**, a fresh random **96-bit nonce**
  per encryption, and a 128-bit tag.
- The AAD binds the ciphertext to vault id, secret id, scope, and secret name.
  Moving a ciphertext to another secret, scope, or name fails authentication, so
  renames and project moves re-encrypt with a new nonce.
- The master key is wrapped under each unlock key with method-specific AAD
  (envelope encryption). Changing a credential rewraps the master key; rotating
  the master key re-encrypts every secret and re-signs metadata.

### Metadata authentication

Authoritative metadata — projects, secret names, origins, agent hashes and
project lists, settings — is canonicalized and covered by:

```text
metaMac = HMAC-SHA256(HKDF(masterKey), canonicalJson(meta))
```

The MAC is verified on unlock and recomputed on every persist. A modified
allowlist or injected agent record fails closed: the key is wiped and service is
refused. `usage.json` (`lastUsedAt`) is deliberately outside the MAC because it
is non-authoritative and never consulted for authorization.

### What is not encrypted

Secret **names**, project names, **allowed origins**, ids, timestamps, KDF
parameters, wrapped keys, nonces, tags, and the MAC are plaintext in
`vault.json`. Only values are encrypted. Listing still requires an unlocked
vault, but anyone who can read the file can see its structure and destinations.

## Unlock methods

- **Passphrase** — scrypt, random 16-byte salt, `N=65536`, `r=8`, `p=1`,
  32-byte output, `maxmem` 128 MiB. Stored parameters are validated on load
  (minimum `2^14`, maximum `2^16` matching the 128 MiB memory ceiling) so a
  tampered file cannot silently weaken or exhaust the KDF. Passphrases are
  12–4096 characters.
- **Key code** — 32 random bytes encoded as Crockford-style base32 with an
  `SVK1-` prefix, then HKDF-SHA256 with a random 16-byte salt. Input ignores
  dashes/whitespace and normalizes `I`/`L`→`1`, `O`→`0`.

Both may be configured. Unlock and step-up happen only in the browser. A recovery
key code is returned once at creation or regeneration and never stored in
plaintext.

Unlock and step-up attempts are rate-limited per session and globally, and only
one scrypt verification runs at a time. A monotonic lock-generation counter is
checked after every async `scrypt` wait so a concurrent lock prevents in-flight
`unlock` or `/api/step-up` calls from installing keys or tokens. Credential
rotations are serialized via an explicit mutex and master-key generation check.

## Runtime

- The daemon binds **`127.0.0.1` only** on an ephemeral port. Every request must
  carry the exact `Host: 127.0.0.1:<port>` header, which blocks DNS rebinding.
- Browser state-changing requests require an in-memory session cookie
  (`HttpOnly; SameSite=Strict; Path=/; Max-Age=86400`), an exact `Origin` match
  when present, `Sec-Fetch-Site` of `same-origin` or `none`, and a per-session
  CSRF token compared in constant time.
- No CORS headers. JSON APIs are `Cache-Control: no-store`. The UI uses a strict
  CSP with no inline scripts or styles. Values never appear in URLs.
- MCP access uses a separate random 256-bit capability token in `daemon.json`
  (`0600`). Agent authorization uses hashed per-agent tokens in MAC-protected
  metadata, never cwd or client name.
- Explicit lock wipes the key buffer (`fill(0)`), bumps the lock generation,
  invalidates pending step-up tokens/sessions, and drains in-flight decrypting
  calls under a 60-second bound (`LOCKING` state). Browser tabs synchronize
  locks via `BroadcastChannel` and clear reveal state (plus focused clipboard
  best-effort). There is no inactivity auto-lock of the daemon key.
- State files are written atomically: temp file, file `fsync`, rename, parent
  directory `fsync`, mode `0600`. `restore` holds `daemon.lock` (`O_EXCL`)
  across validation and replacement; `stop` verifies process identity before
  signaling or removing runtime files.

## MCP surface

The MCP server is a stdio JSON-RPC process that reads `daemon.json` and forwards
calls. It has no reveal, export, list-values, or arbitrary-command tool.

- **Self-documenting read-only manual & strict consumer boundary:** `initialize.instructions`,
  MCP resource `basevault://guide/how-it-works` (`resources/list`, `resources/read`),
  MCP prompt `basevault_how_it_works` (`prompts/list`, `prompts/get`), and the
  auto-installed `secrets-vault` skill explicitly instruct agents in other repos
  never to modify BaseVault's install/state/security checks or fall back to `.env`/chat plaintext.
- `use_secret_http` makes one request to an allowlisted origin (*which exact
  `scheme://host[:port]` sites may receive a key*) and returns the
  response, not the credential. In addition to single-header injection, it
  supports **Body Templates** (`body_template` + `secrets`, up to 16 secrets — sending
  multiple keys in an `application/x-www-form-urlencoded` or `application/json` body
  without exposing them to the agent):
  - Authorization across every referenced secret is atomic before decryption or
    network I/O (any missing secret or unallowlisted origin aborts the whole
    request).
  - Duplicate headers are rejected and `Content-Type` must explicitly allow UTF-8
    form-urlencoded or JSON. JSON templates are parsed both before substitution
    (ensuring placeholders stay inside quoted strings) and after substitution.
  - Placeholders undergo single-pass substitution with strict encoding
    (`encodeURIComponent` for form fields; `JSON.stringify(...).slice(1, -1)`
    for JSON strings), preventing double-expansion and delimiter smuggling.
  - Serialized wire payload buffers are zeroed (`fill(0)`) on settlement.
- `git_clone` lets the vault run git itself with an isolated environment and
  HTTPS-only policy; the token is passed as the HTTPS password and never enters
  the agent context, git config, or disk.
- Exact echoes of every injected credential — plus `encodeURIComponent`,
  form-encoded (`+`), and JSON-escaped variants — are redacted longest-first in
  responses, though a destination that transforms a value can still leak it.
- `scaffold_secret` (`POST /mcp-api/scaffold`) lets agents create project-scoped
  **Needs Secret** (`pending`) placeholders with strict guardrails:
  - Target `project` must be explicitly approved for the agent (`Global` is refused with `403 PROJECT_NOT_ALLOWED`).
  - Payloads are metadata-only (`secret_name`, optional HTTPS `allowed_origins`, optional sanitized `note`); passing any secret-value field or unexpected property returns `400` without echoing or logging the rejected value.
  - Collisions with any existing `ready` or `pending` secret fail with `409` so agents cannot mutate origin allowlists before promotion.
  - Requests are sliding-window rate-limited (`429`), audited under `mcp_scaffold`, authenticated in `metaMac` (`status`, `requestedBy`, `requestNote`), and blocked from decryption/use/reveal (`409 SECRET_PENDING`) until the human enters the value via step-up-protected UI promotion. Unpopulated pending scaffolds are permanently removed if their owning project is deleted.
- Agent tokens are project-scoped. A project outside the approved list returns
  `403 PROJECT_NOT_ALLOWED`; Global-only calls are deterministic.

## Outbound request vetting

Before connecting, the daemon rejects URLs that resolve to private, loopback
(except explicit literals), link-local, metadata, CGNAT, or IPv6-private ranges.
DNS answers are checked and the resolved public IP is pinned for the actual
request, preventing rebinding between check and connect. Redirects are disabled
for git; HTTP responses are returned as-is, including 3xx. The HTTP proxy never
follows redirects, so `Authorization` and other injected headers are never
forwarded to a cross-origin `Location` host (for example a CDN, Xet/LFS host,
or S3). Response headers, including `Location`, are not returned to the caller.

## Threat model

### Protects against

- **Vault file at rest** — backups, disk images, or a stolen `vault.json` reveal
  ciphertext and authenticated metadata, not values.
- **Wrong credentials and tampering** — wrong passphrase/key code, altered
  ciphertext, swapped AAD fields, or modified metadata fail authentication.
  Deep-load validation includes an exact 1:1 id bijection between metadata and
  ciphertext records.
- **Offline guessing of a strong passphrase** — scrypt is memory-hard per attempt.
- **Cross-site browser attacks** — loopback binding, strict Host/Origin checks,
  SameSite cookies, CSRF, no CORS, and CSP.
- **Plaintext in logs and URLs** — values and credentials are never logged or
  placed in URLs. Audit entries are metadata-only and bounded.
- **Step-up reveal abuse** — browser-only, fresh single-use 120-second token,
  absent from MCP; clipboard overwrite after 40 seconds.
- **Use-by-name leakage in normal operation** — tools return response data, not
  the injected credential; exact echoes are redacted.
- **SSRF** — private/loopback/metadata addresses are rejected before connect, DNS
  rebinding is detected, and the vetted IP is pinned.
- **Git exfiltration through config/protocol/redirects** — isolated environment,
  HTTPS-only protocol policy, redirects disabled.
- **Agent scope abuse** — tokens are project-scoped and hashed.

### Does not protect against

- **Compromised user account, root, or malware** — anything running as your user
  can read `daemon.json`, attach to the process, inject into the browser, read the
  clipboard, or wait for an unlocked vault. Root can read process memory.
- **A leaked unlocked session** — anyone with your local user context can use
  secrets until the vault is explicitly locked. UI step-up expiry does not revoke
  agents.
- **Memory access** — plaintext exists in daemon and browser memory while in use;
  JavaScript strings cannot be reliably zeroized. Key wiping is best-effort.
- **A compromised destination** — the daemon must decrypt to send a credential;
  the destination sees it. A malicious allowed service can log or transform it.
- **An agent misusing an allowed destination** — redaction cannot stop
  exfiltration by the target or through response transformations.
- **Clipboard retention** — the 40-second overwrite is best-effort; clipboard
  managers and accessibility tools may retain copies.
- **Local transport sniffing** — the UI uses plain HTTP on loopback, not TLS; a
  privileged local attacker is already inside the trust boundary.
- **Rollback or deletion of the vault file** — GCM protects records, but a local
  attacker who can write files can restore an older vault. There is no remote
  witness.
- **Metadata privacy** — names, projects, and origins are visible to anyone who
  can read the file.
- **Weak passphrases or a key code stored beside the vault** — scrypt cannot
  rescue a guessable passphrase, and co-located key material defeats at-rest
  encryption.

## Operational guidance

- Lock the vault when you finish a session; do not rely on the UI timeout.
- Give each agent its own token and only the projects it needs.
- Allowlist one exact origin per secret. Do not add a provider-wide origin unless
  the secret must reach every endpoint on it.
- Keep backups and credentials separate. Test a restore before you need it.
- Rotate the master key after any suspected credential exposure and revoke the
  affected agent token.
- Treat secret names and project names as non-secret metadata.
- Use the hidden TTY prompt (not `--token`) whenever an agent runs
  `Secrets connect`, so `sva_...` tokens never enter model transcripts. `--token-file`
  requires strict `0600` permissions (zero group/other bits), `--print` redacts
  tokens unless `--with-token` is passed, and unrelated child spawns strip
  `SECRETS_AGENT_TOKEN`. Keep project-scoped MCP config files (`.mcp.json`,
  `.cursor/mcp.json`, `.agents/mcp_config.json`, `.codex/config.toml`,
  `opencode.json`, `.qwen/settings.json`, `.zed/settings.json`) out of version
  control (automated via `.git/info/exclude` for `--scope project`).
- Report vulnerabilities per [SECURITY.md](../SECURITY.md), not in a public issue.
