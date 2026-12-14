import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SERVER_VERSION = JSON.parse(
  fs.readFileSync(path.join(APP_ROOT, 'package.json'), 'utf8'),
).version;
const SERVER_NAME = 'secrets-vault';
const SUPPORTED_PROTOCOLS = ['2024-11-05'];
const AGENT_TOKEN = process.env.SECRETS_AGENT_TOKEN;

const TOOLS = [
  {
    name: 'vault_status',
    description:
      'STEP 1 - always call this first. Reports whether the daemon is running and the vault is unlocked. When unlocked it also lists the exact project names to pass to the other tools. Never returns secret values. Example: vault_status with no arguments.',
    annotations: {
      title: 'Vault Status',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'list_secrets',
    description:
      'STEP 2 - list the secret NAMES available to one project, plus global ones. Never returns values. Names are case-sensitive and usually describe the service. Omit "project" (or pass null or use "global") to list only Global secrets. Example: { "project": "acme-api" } returns [{"name":"acme_cloudflare_token","scope":"project"}].',
    annotations: {
      title: 'List Secrets',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        project: {
          type: ['string', 'null'],
          description:
            'Project name exactly as shown by vault_status. Omit, pass null, or use "global" for Global-only access.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'use_secret_http',
    description:
      'STEP 3 - call an HTTP API with one or more stored secrets. Supports header injection (secret_name + header_name/value_prefix), multi-secret form/JSON body template injection (body_template + secrets), or both combined. Every referenced secret must allow the target destination origin (exact scheme+host+port). Returns only { status, statusText, contentType, body, truncated } with all raw and encoded secret variants redacted. Header example: { "project": "acme-api", "secret_name": "acme_cloudflare_token", "url": "https://api.cloudflare.com/client/v4/user/tokens/verify" }. Form body example: { "project": "acme-api", "url": "https://oauth2.example.com/token", "method": "POST", "headers": { "Content-Type": "application/x-www-form-urlencoded" }, "secrets": [{ "name": "OAUTH_CLIENT_ID", "placeholder": "{{client_id}}" }, { "name": "OAUTH_CLIENT_SECRET", "placeholder": "{{client_secret}}" }, { "name": "OAUTH_REFRESH_TOKEN", "placeholder": "{{refresh_token}}" }], "body_template": "grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}" }.',
    annotations: {
      title: 'Authenticated HTTP Request',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        project: {
          type: ['string', 'null'],
          description:
            'Project name used to resolve the secret(s). Omit, pass null, or use "global" for Global-only access.',
        },
        secret_name: {
          type: 'string',
          description:
            'Header secret name (case-sensitive). Optional when using body_template + secrets.',
        },
        url: {
          type: 'string',
          description: 'Target https URL. Plain http is only allowed for loopback addresses.',
        },
        method: {
          type: 'string',
          enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'],
          description: 'HTTP method (default GET).',
        },
        headers: {
          type: 'object',
          description:
            'Additional request headers (max 30, no duplicate names). Required when using body_template: Content-Type ("application/x-www-form-urlencoded" or "application/json"). The secret header is set last and wins.',
          additionalProperties: { type: 'string' },
        },
        body: {
          type: 'string',
          description:
            'Optional raw request body (not allowed for GET/HEAD, mutually exclusive with body_template, max 64 KiB).',
        },
        body_template: {
          type: 'string',
          description:
            'Template body containing {{placeholder}} tokens (not allowed for GET/HEAD, max 64 KiB). Requires secrets array and Content-Type "application/x-www-form-urlencoded" or "application/json".',
        },
        secrets: {
          type: 'array',
          maxItems: 16,
          description:
            'Secrets to substitute into body_template (max 16). Each entry maps a stored secret name to an exact {{placeholder}} token. Every secret must allow the target URL origin.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Secret name (case-sensitive).' },
              placeholder: {
                type: 'string',
                description: 'Exact {{placeholder}} token present in body_template.',
              },
              value_prefix: {
                type: 'string',
                description: 'Optional literal prefix prepended before Content-Type encoding (default "").',
              },
            },
            required: ['name', 'placeholder'],
            additionalProperties: false,
          },
        },
        header_name: {
          type: 'string',
          description: 'Header that receives secret_name (default Authorization).',
        },
        value_prefix: {
          type: 'string',
          description: 'Prefix before secret_name, e.g. "Bearer " or "" (default "Bearer ").',
        },
      },
      required: ['url'],
      additionalProperties: false,
    },
  },
  {
    name: 'git_clone',
    description:
      'Clone a private HTTPS git repository using a stored secret as the password. The vault runs git itself, so the token never enters your context, git config, or disk. repo_url must be https and its origin (usually https://github.com) must be allowlisted on the secret. destination must be an ABSOLUTE path that is absent or empty. username defaults to x-access-token, which GitHub accepts for personal and installation tokens. Read-only: there is no push or fetch tool. Example: { "project": "acme-api", "secret_name": "acme_github_token", "repo_url": "https://github.com/your-org/example-repo.git", "destination": "/home/you/code/example-repo" }.',
    annotations: {
      title: 'Authenticated Git Clone',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        project: {
          type: ['string', 'null'],
          description:
            'Project name used to resolve the secret. Omit, pass null, or use "global" for Global-only access.',
        },
        secret_name: { type: 'string', description: 'Secret name (case-sensitive).' },
        repo_url: {
          type: 'string',
          description: 'HTTPS clone URL, for example https://github.com/owner/repo.git.',
        },
        destination: {
          type: 'string',
          description: 'Absolute local path for the clone. Must be absent or an empty directory.',
        },
        username: {
          type: 'string',
          description: 'Git HTTPS username (default x-access-token, correct for GitHub).',
        },
        branch: { type: 'string', description: 'Optional single branch to clone.' },
        depth: {
          type: 'number',
          description: 'Optional shallow clone depth, 1-5000. Omit for a full clone.',
        },
      },
      required: ['secret_name', 'repo_url', 'destination'],
      additionalProperties: false,
    },
  },
  {
    name: 'lock_vault',
    description: 'Immediately lock the shared vault and wipe the in-memory key.',
    annotations: {
      title: 'Lock Vault',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
];

// The shared daemon client (readDiscovery + daemonRequest) lives in
// src/daemon-client.mjs.
import { daemonRequest } from './daemon-client.mjs';

function requireArgs(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    throw new Error('Tool arguments must be an object.');
  }
  return args;
}

const HANDLERS = {
  vault_status: () =>
    daemonRequest('/mcp-api/status', { timeoutMs: 5000, agentToken: AGENT_TOKEN }),

  list_secrets: (args) =>
    daemonRequest('/mcp-api/list', {
      method: 'POST',
      body: { project: requireArgs(args).project },
      timeoutMs: 10000,
      agentToken: AGENT_TOKEN,
    }),

  use_secret_http: (args) => {
    const input = requireArgs(args);
    return daemonRequest('/mcp-api/use', {
      method: 'POST',
      body: {
        project: input.project,
        name: input.secret_name,
        url: input.url,
        method: input.method,
        headers: input.headers,
        body: input.body,
        bodyTemplate: input.body_template,
        secrets: Array.isArray(input.secrets)
          ? input.secrets.map((entry) =>
              entry && typeof entry === 'object' && !Array.isArray(entry)
                ? {
                    name: entry.name,
                    placeholder: entry.placeholder,
                    ...(entry.value_prefix !== undefined
                      ? { valuePrefix: entry.value_prefix }
                      : {}),
                  }
                : entry,
            )
          : input.secrets,
        headerName: input.header_name,
        valuePrefix: input.value_prefix,
      },
      timeoutMs: 30000,
      agentToken: AGENT_TOKEN,
    });
  },

  git_clone: (args) => {
    const input = requireArgs(args);
    return daemonRequest('/mcp-api/git-clone', {
      method: 'POST',
      body: {
        project: input.project,
        name: input.secret_name,
        repo_url: input.repo_url,
        destination: input.destination,
        username: input.username,
        branch: input.branch,
        depth: input.depth,
      },
      timeoutMs: 240000,
      agentToken: AGENT_TOKEN,
    });
  },

  lock_vault: () =>
    daemonRequest('/mcp-api/lock', {
    method: 'POST',
    body: {},
    timeoutMs: 5000,
    agentToken: AGENT_TOKEN,
  }),
};

async function handleToolCall(id, params) {
  const name = params?.name;
  if (typeof name !== 'string' || !HANDLERS[name]) {
    return errorResponse(id, -32602, 'Unknown tool.');
  }
  try {
    const result = await HANDLERS[name](params.arguments ?? {});
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      },
    };
  } catch (error) {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: error?.message || 'Tool call failed.' }],
        isError: true,
      },
    };
  }
}

function errorResponse(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

async function handleMessage(message) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') {
    return errorResponse(null, -32600, 'Invalid Request');
  }

  const hasId = Object.prototype.hasOwnProperty.call(message, 'id');
  const method = message.method;

  if (typeof method !== 'string') return null; // Responses are ignored by a stdio server.

  if (method === 'initialize') {
    if (!hasId) return null;
    const requested = message.params?.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOLS.includes(requested)
      ? requested
      : SUPPORTED_PROTOCOLS[0];
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        protocolVersion,
        capabilities: { tools: {}, resources: {}, prompts: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions: `SECRETS VAULT - a local encrypted credential store belonging to the human on this machine.

ZERO-PLAINTEXT WORKFLOW
vault_status -> list_secrets -> use_secret_http or git_clone. The vault makes the network call itself and returns only the result. Never request, receive, or handle a raw secret value.

THE ONE RULE
No tool returns a secret value, and no argument can ask for one. Every tool that touches a credential makes the network call itself and returns only the result. Do not ask the human to paste a secret into chat, do not try to reconstruct one, and do not write one to a file, URL, command line, git remote, or log.

WHAT IS STORED
- Projects are named workspaces, for example "acme-api". Lookup checks the project first, then global scope.
- Secrets are a case-sensitive name plus an encrypted value plus an allowlist of destination origins. Names are descriptive, for example acme_github_token or acme_cloudflare_token.
- Destinations are exact scheme + host + port, for example https://api.github.com. A secret works ONLY on its allowlisted origins, so the same name cannot be replayed against a server you invent.

STANDARD FLOW - do this in order, every time
1. vault_status with no arguments.
   Returns { vaultExists, locked, methods, projects[], uiIdleMs, inFlight, locking, agent? }.
   If locked is true, stop and ask the human to open the Secrets UI and unlock. Do not retry in a loop.
2. list_secrets with { "project": "<exact name from step 1>" }, or with no project argument for Global-only access.
   Returns { project, secrets: [{ name, scope }] } where scope is "project" or "global".
   Match the service you need against the NAME. If nothing matches, report the names that do exist and ask the human to add or rename one. Never invent or guess a name.
3. use_secret_http or git_clone, one network operation per call.

AGENT TOKENS
Every MCP process must be given SECRETS_AGENT_TOKEN (a token created in the Secrets UI under Agents). The token is scoped to specific projects and can always read Global secrets. A call for a project outside that scope is refused with 403 PROJECT_NOT_ALLOWED. Omit the project (or pass "global") for Global-only access.

use_secret_http ARGUMENTS
- project: exact project name, case-sensitive.
- secret_name: exact header secret name, case-sensitive (optional if using body_template + secrets).
- url: https only (plain http is allowed only for 127.0.0.1, ::1, and localhost). Credentials inside the URL are rejected.
- method: GET, POST, PUT, PATCH, DELETE, or HEAD. Default GET. GET and HEAD cannot carry a body or body_template.
- body: a raw string, max 64 KiB. Mutually exclusive with body_template.
- body_template: template string containing {{placeholder}} tokens, max 64 KiB. Requires headers["Content-Type"] set to "application/x-www-form-urlencoded" or "application/json" (valid JSON with every placeholder inside a quoted string). Substituted in a single pass with strict Content-Type encoding.
- secrets: array of up to 16 { name, placeholder, value_prefix? } entries for body_template. Every secret must allow the target destination origin.
- headers: extra headers as an object of strings, max 30 (no duplicate header names). Use for Content-Type, Accept, X-Auth-Email, and similar.
- header_name: which header receives secret_name. Default "Authorization".
- value_prefix: text placed before secret_name. Default "Bearer ". Set "" to send the raw value.
Returns { status, statusText, contentType, body, truncated } with all raw and encoded secret variants redacted. Treat it like any HTTP response. A 401 or 403 means the credential or its permissions are wrong for that service: report it, do not retry blindly.

BODY TEMPLATE RECIPES
- OAuth 2.0 token refresh (3 secrets): method "POST", headers { "Content-Type": "application/x-www-form-urlencoded" }, secrets [{ "name": "OAUTH_CLIENT_ID", "placeholder": "{{client_id}}" }, { "name": "OAUTH_CLIENT_SECRET", "placeholder": "{{client_secret}}" }, { "name": "OAUTH_REFRESH_TOKEN", "placeholder": "{{refresh_token}}" }], body_template "grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}".
- JSON API body: headers { "Content-Type": "application/json" }, body_template "{\"apiKey\":\"{{api_key}}\"}" (placeholders always inside quoted JSON strings).

HEADER RECIPES
- GitHub REST API: defaults are correct (Authorization: Bearer <token>).
- Cloudflare API Token: defaults are correct; use https://api.cloudflare.com.
- Cloudflare Global API Key: only when the human says it is a Global Key. Use header_name "X-Auth-Key", value_prefix "", and headers { "X-Auth-Email": "<account email from the human>" }. Two headers are fine; only one carries the secret.
- Generic key header: header_name "X-API-Key" with value_prefix "".
- Query-string keys such as ?api_key=... are NOT supported. Ask the human for a header-based auth method instead.
- HTTP Basic auth (username plus password) is NOT supported here. For git over HTTPS use git_clone.

COMMON REFUSALS AND WHAT THEY MEAN
- "Secret ... was not found in project ..." - wrong name or wrong project. Call list_secrets and use the exact string.
- "is not allowed for that destination" - that origin is not allowlisted for the secret. Tell the human the precise origin to add, for example: add https://api.github.com for that secret in the web UI. Do not retry until they confirm they added it.
- "The vault is locked." - ask the human to unlock in the browser; the key stays only in the daemon's memory.
- "Vault unavailable: the Secrets daemon is not running" - ask the human to run the Secrets command in a terminal.

GIT CLONE
git_clone with { project, secret_name, repo_url, destination, username?, branch?, depth? }.
- The vault runs git itself and sends the token as the HTTPS password, so it never enters your context, git config, or disk.
- destination must be an ABSOLUTE path and must be absent or empty, for example /home/you/code/example-repo.
- repo_url must be https and its origin (usually https://github.com) must be allowlisted on the secret.
- username defaults to x-access-token, which GitHub accepts for personal and installation tokens.
- Read-only. There is no push or fetch tool; if asked to push, say the vault only offers clone.
- Returns { ok, destination, branch, url, output }. If git reports "Authentication failed", the token lacks access to that repository.

LIMITS
- Response bodies over 64 KiB come back cut off with "truncated": true. Narrow the request with pagination, per_page, or field filters rather than asking for the secret.
- One request per call. Multi-request protocols (AWS SigV4, OAuth device flow, git push) are not supported. Say so plainly instead of improvising.`,
      },
    };
  }

  if (!hasId) return null; // notifications/initialized and similar notifications.

  if (method === 'ping') {
    return { jsonrpc: '2.0', id: message.id, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: message.id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    return handleToolCall(message.id, message.params);
  }
  if (method === 'resources/list') {
    return { jsonrpc: '2.0', id: message.id, result: { resources: [] } };
  }
  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id: message.id, result: { prompts: [] } };
  }
  return errorResponse(message.id, -32601, 'Method not found');
}

function writeMessage(message) {
  if (!message) return;
  try {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  } catch {
    // stdout is the protocol channel; there is nothing safe to do if it closes.
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    writeMessage(errorResponse(null, -32700, 'Parse error'));
    return;
  }
  Promise.resolve(handleMessage(message))
    .then(writeMessage)
    .catch(() => {
      // Keep the protocol alive; individual tool errors are already handled.
    });
});

rl.on('close', () => process.exit(0));
process.on('SIGINT', () => process.exit(0));
process.on('SIGTERM', () => process.exit(0));
