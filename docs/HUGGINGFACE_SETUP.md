# Global `HF_TOKEN` — Hugging Face setup for BaseVault

BaseVault can store one **Global** Hugging Face User Access Token named
`HF_TOKEN` and use it only for the exact origins you allowlist. The token value
stays encrypted in the vault and is never shown to agents; you paste it once in
the BaseVault web UI.

## Secret definition (no value)

| Field | Value |
| --- | --- |
| **Name** | `HF_TOKEN` |
| **Project** | **Global** (leave the Project selector on `Global — available to every project`) |
| **Value** | Your `hf_...` token from <https://huggingface.co/settings/tokens>. Paste it only into the BaseVault UI. |
| **Allowed API origins** | The four exact origins below (pick each entry in the **Hugging Face** origin preset group, or type one per line) |

```text
https://huggingface.co
https://router.huggingface.co
https://api.endpoints.huggingface.cloud
https://datasets-server.huggingface.co
```

`{{HF_TOKEN}}` below is notation for the injected secret, not literal text you
type in the UI. With the default header mode BaseVault sends
`Authorization: Bearer {{HF_TOKEN}}` (`header_name: "Authorization"`,
`value_prefix: "Bearer "`).

### Origins are exact — no wildcards

BaseVault matches allowed origins exactly: `scheme://host[:port]`, with no
paths, credentials, or wildcards. `https://huggingface.co` matches every path
on that host (`/api/...`, `/resolve/...`, `/mcp`, ...). It does not match
`router.huggingface.co` or any `*.hf.space` host. A secret can list at most
**20** allowed origins.

The **origin preset picker** in the New secret dialog has a **Hugging Face**
group with the four core origins. Selecting one entry adds exactly that one
origin; pick all four. Per-Space and per-Job origins are not wildcarded — add
each exact host on demand in **Allowed API origins**.

## Token roles and permissions

Create the token at <https://huggingface.co/settings/tokens>. Supported token
types are **Read**, **Write**, and **Fine-grained**.

- For a Global secret reused across many services, prefer a **fine-grained,
  read-only** token with only the permissions and repositories you need. Reserve
  Write tokens for workflows that truly need to create or update Hub resources.
- BaseVault controls only **which destinations** can receive the token. Actual
  access — Hub writes, Inference Providers billing, Jobs execution, Inference
  Endpoints management, MCP tool visibility, private repos, and gated repos —
  is governed by the token's Hugging Face permissions, plus any organization
  approval or gated-model license acceptance on Hugging Face.
- For gated or private repositories and datasets, confirm your Hugging Face
  account has accepted the gate and that the token's permissions include them.

## Core origins and what they cover

| Origin | Injected header | Services |
| --- | --- | --- |
| `https://huggingface.co` | `Authorization: Bearer {{HF_TOKEN}}` | Hub REST API (`/api/whoami-v2`, `/api/models`, `/api/datasets`, `/api/spaces`, `/api/jobs`), webhooks, the initial `/resolve/...` request, and the official Hugging Face MCP server at `https://huggingface.co/mcp` (exposed tools follow the token's scopes). |
| `https://router.huggingface.co` | `Authorization: Bearer {{HF_TOKEN}}` | Inference Providers (`/v1/chat/completions`, `/v1/embeddings`, `/v1/audio/transcriptions`, `/v1/audio/speech`) and HF Inference (`/hf-inference/models/...`). |
| `https://api.endpoints.huggingface.cloud` | `Authorization: Bearer {{HF_TOKEN}}` | Dedicated Inference Endpoints management (`/v2/endpoint/{namespace}`, `/v2/compute/{namespace}`). Some catalog recipe endpoints (`recommended-config`) currently require OAuth tokens rather than classic access tokens. |
| `https://datasets-server.huggingface.co` | `Authorization: Bearer {{HF_TOKEN}}` | Datasets Server REST API: row previews, metadata, search, filtering, and Parquet exports for private or gated datasets. |

For the official Hugging Face MCP server, `use_secret_http` proxies one request
per call and returns no response headers. A request to `https://huggingface.co/mcp`
uses the `https://huggingface.co` origin; if the remote MCP server requires a
session header across multiple calls, complete that session in a client that
holds its own Hugging Face authorization. Exposed MCP tools still depend on the
token's Hugging Face scopes.

## Spaces, ZeroGPU, and Jobs (add exact origins on demand)

### Spaces API and ZeroGPU: `https://<space>.hf.space`

Wildcards are not supported. Add the exact Space origin, for example
`https://my-demo.hf.space`, in **Allowed API origins** on the `HF_TOKEN` secret
(or keep the Space in a separate project secret with its own token if you do
not want the global `HF_TOKEN` to reach it). Each added Space origin counts
toward the 20-origin limit.

- **Preferred header for public and ZeroGPU Space calls:** use
  `header_name: "X-HF-Authorization"` with `value_prefix: "Bearer "`. Hugging
  Face consumes this header without exposing `HF_TOKEN` to the Space's own
  Python or Gradio code, while still drawing on the caller's ZeroGPU quota.
- Use the default `Authorization: Bearer ...` header only for trusted or
  private Spaces that explicitly require it; do not send the global token to
  third-party Space code as `Authorization`.

Example `use_secret_http` call:

```json
{
  "project": null,
  "secret_name": "HF_TOKEN",
  "url": "https://my-demo.hf.space/",
  "method": "POST",
  "header_name": "X-HF-Authorization",
  "value_prefix": "Bearer "
}
```

### Hugging Face Jobs exposed ports: `https://<job-id>--<port>.hf.jobs`

Wildcards are not supported. Add the exact Job origin, for example
`https://abc123def--7860.hf.jobs`, in **Allowed API origins**. Use the default
header `Authorization: Bearer {{HF_TOKEN}}` (`project: null` or the agent's
approved project; Global secrets resolve from both). Each Job origin counts
toward the 20-origin limit.

## Legacy host excluded

**Do not add `https://api-inference.huggingface.co`.** It is permanently shut
down (HTTP 404 or 410) and replaced by `https://router.huggingface.co`. It is
not in the preset list, and you should not add it manually. BaseVault will
refuse to send `HF_TOKEN` to it unless you explicitly add that origin.

## Redirect, Xet, and CDN safety

The BaseVault outbound HTTP proxy **never follows HTTP redirects**. It returns
the upstream `3xx` response as-is (`status`, `statusText`, `contentType`,
`body`, `truncated`) and does not return response headers such as `Location`.
Therefore the long-lived `Authorization: Bearer {{HF_TOKEN}}` header is never
forwarded across a cross-origin redirect to storage, CDN, Xet/LFS, or S3 hosts,
including `cas-server.xethub.hf.co`, `cas-server.xethub-eu.hf.co`,
`transfer.xethub.hf.co`, `cdn-lfs-us-1.hf.co`, `us.aws.cdn.hf.co`,
`us.gcp.cdn.hf.co`, and legacy `cas-bridge.xethub.hf.co`.

Consequences:

- A `GET https://huggingface.co/.../resolve/...` call that redirects to a CDN or
  Xet host returns `302` (or another `3xx`) instead of downloading the file
  through BaseVault. The redirect target does not receive the token.
- `hf_xet` 1.8.0+ direct downloads and uploads to Amazon S3 do not go through
  BaseVault at all. BaseVault only proxies the single HTTP call made through
  `use_secret_http`; it does not run the `hf` CLI or `hf_xet`.

## Add the secret in the BaseVault UI

1. Open BaseVault at `http://127.0.0.1:<port>/` (for example
   `http://127.0.0.1:36639/` if that is the URL printed by `Secrets status`).
2. Select **Global** in the left pane, then click **New secret**.
3. Set **Name** to `HF_TOKEN`.
4. Keep **Project** on **`Global — available to every project`**.
5. Paste your `hf_...` token into **Value** (the field stays masked). Do not
   paste the token into chat, a shell command, or a file.
6. In **Allowed API origins**, add the four core origins. Use the **Add a known
   provider…** picker's **Hugging Face** group (select each of the four
   entries), or paste the four lines from the definition above.
7. Add any exact `https://<space>.hf.space` or
   `https://<job-id>--<port>.hf.jobs` origin now or later under **Edit**.
8. Click **Save secret**.

Global scope is visible to every valid agent token (project-scoped tokens
always include Global). Confirm the secret card is under **Global** and shows
the four origins in the right-hand inspector. The token value is never shown to
agents; they use it only by name.

## Secret-free verification

Run the helper from the BaseVault repository (never uses `/reveal`, never prints
the token):

```bash
# In a harness that already exports SECRETS_AGENT_TOKEN:
node src/verify-hf-token.mjs

# Or with an agent-token file that has strict 0600 permissions:
node src/verify-hf-token.mjs --token-file /path/to/agent-token
```

It calls `POST /mcp-api/use` with `project: null`, `name: "HF_TOKEN"`,
`url: "https://huggingface.co/api/whoami-v2"`, `method: "GET"` and prints only:

```text
HTTP 200 OK
username: your-hf-username
account type: user
orgs: your-org
```

The Global-only lookup (`project: null`) fails if `HF_TOKEN` is stored in a
single project instead of Global. An HTTP 403 with `DESTINATION_NOT_ALLOWED`
means `https://huggingface.co` is missing from the secret's allowed origins. An
HTTP 401 or 404 from Hugging Face means the token is invalid, expired, or lacks
permission.

Direct MCP tool call equivalent:

```json
{
  "project": null,
  "secret_name": "HF_TOKEN",
  "url": "https://huggingface.co/api/whoami-v2",
  "method": "GET"
}
```

## Limitations and Secrets Project follow-up

This scaffolding uses only what BaseVault already supports (exact-origin
allowlists plus per-call `header_name` / `value_prefix`). The following gaps are
not worked around by changing the core proxy or origin engine; they would need
Secrets Project code changes if native support is wanted later:

- **Secret-name presets/templates.** BaseVault has no preset or slot registry
  for named secrets; `ORIGIN_PRESETS` only adds origin strings. A native
  `HF_TOKEN` template would need a secret-preset definition (preset id, display
  name, default secret name, default scope `global`, origins array, docs link,
  and optional default `header_name` / `value_prefix` guidance), storage for
  that definition, and UI/API support to instantiate a secret with those
  values without a token.
- **Wildcard Space/Job origins.** Allowed origins are stored as exact
  `scheme://host[:port]` strings, validated in `validateAllowedOrigins`, and
  matched with an exact `allowedOrigins.includes(targetOrigin)` check in
  `resolveForUse` and `resolveManyForUse`. There is no wildcard syntax and a
  secret is capped at 20 origins. Native `https://<space>.hf.space` or
  `https://<job-id>--<port>.hf.jobs` patterns would need a validated pattern
  origin type (for example a single-label host wildcard), matching logic with
  the same exact-origin guarantees, metadata-MAC compatibility, and UI input.
- **Per-origin header rules.** The schema stores origins as strings only, so a
  Space origin cannot remember `X-HF-Authorization` automatically. Callers pass
  `header_name: "X-HF-Authorization"` and `value_prefix: "Bearer "` per request.
  Native support would need a per-origin header map on the secret (for example
  `originHeaders: { "https://my-demo.hf.space": { headerName: "X-HF-Authorization", valuePrefix: "Bearer " } }`)
  and UI fields for it.
- **Hub `/resolve/...` downloads.** BaseVault deliberately returns `3xx`
  responses without following them or returning `Location`, so CDN, Xet/LFS,
  and S3 redirects cannot complete through `use_secret_http`. If native
  downloads are needed, add an explicit opt-in redirect mode that re-validates
  every redirect target, follows only same-origin or explicitly allowlisted
  storage origins, strips `Authorization` on cross-origin hops, and caps redirect
  count. Never blindly forward the header.
- **Official Hugging Face MCP server sessions.** `use_secret_http` makes one
  request per call, drops response headers (including `Mcp-Session-Id`), and
  caps responses at 64 KiB. Full MCP Streamable HTTP sessions against
  `https://huggingface.co/mcp` would need session-header retention/return
  (allowlisted response headers) and streaming or a larger response cap; for now
  use a client that holds its own Hugging Face authorization for that server.
- **No follow-up needed for `X-HF-Authorization`.** Existing `header_name` and
  `value_prefix` fields already support it; this document and the tests cover it.
