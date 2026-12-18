import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

import {
  BASEVAULT_GUIDE_MARKDOWN,
  GUIDE_PROMPT_NAME,
  GUIDE_RESOURCE_URI,
  INITIALIZE_INSTRUCTIONS,
  MCP_PROMPTS,
  MCP_RESOURCES,
} from './mcp-guide.mjs';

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
    name: 'scaffold_secret',
    description:
      'Create a metadata-only pending ("Needs Secret") slot inside an approved project so the human can supply the value later in the BaseVault web UI. Never accepts secret values, refuses Global scope, and refuses to overwrite any existing ready or pending secret.',
    annotations: {
      title: 'Scaffold Pending Secret',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        project: {
          type: 'string',
          description:
            'Approved project name exactly as shown by vault_status. Scaffolding directly into Global is not allowed.',
        },
        secret_name: {
          type: 'string',
          description: 'New secret name (1-128 chars: letters, digits, dot, underscore, hyphen).',
        },
        allowed_origins: {
          type: 'array',
          maxItems: 20,
          items: { type: 'string' },
          description: 'Optional exact https origins (or loopback http origins) to pre-configure.',
        },
        note: {
          type: 'string',
          description: 'Optional short single-line context note (max 200 chars; no secret values).',
        },
      },
      required: ['project', 'secret_name'],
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

const ALLOWED_SCAFFOLD_TOOL_KEYS = new Set([
  'project',
  'secret_name',
  'allowed_origins',
  'note',
]);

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

  scaffold_secret: (args) => {
    const input = requireArgs(args);
    for (const key of Object.keys(input)) {
      if (!ALLOWED_SCAFFOLD_TOOL_KEYS.has(key)) {
        throw new Error(
          'scaffold_secret accepts only project, secret_name, allowed_origins, and note; secret values are forbidden.',
        );
      }
    }
    const body = {
      project: input.project,
      name: input.secret_name,
      ...(input.allowed_origins !== undefined ? { allowedOrigins: input.allowed_origins } : {}),
      ...(input.note !== undefined ? { note: input.note } : {}),
    };
    return daemonRequest('/mcp-api/scaffold', {
      method: 'POST',
      body,
      timeoutMs: 10000,
      agentToken: AGENT_TOKEN,
    });
  },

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
        instructions: INITIALIZE_INSTRUCTIONS,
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
    return { jsonrpc: '2.0', id: message.id, result: { resources: MCP_RESOURCES } };
  }
  if (method === 'resources/read') {
    const uri = message.params?.uri;
    if (typeof uri !== 'string' || uri !== GUIDE_RESOURCE_URI) {
      return errorResponse(message.id, -32602, 'Resource not found.');
    }
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        contents: [
          {
            uri: GUIDE_RESOURCE_URI,
            mimeType: 'text/markdown',
            text: BASEVAULT_GUIDE_MARKDOWN,
          },
        ],
      },
    };
  }
  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id: message.id, result: { prompts: MCP_PROMPTS } };
  }
  if (method === 'prompts/get') {
    const name = message.params?.name;
    if (typeof name !== 'string' || name !== GUIDE_PROMPT_NAME) {
      return errorResponse(message.id, -32602, 'Unknown prompt.');
    }
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        description: MCP_PROMPTS[0].description,
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: BASEVAULT_GUIDE_MARKDOWN,
            },
          },
        ],
      },
    };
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
