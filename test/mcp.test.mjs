import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { startDaemon } from '../src/daemon.mjs';

const MCP_PATH = fileURLToPath(new URL('../src/mcp.mjs', import.meta.url));

function cookieFrom(response) {
  const values = response.headers.getSetCookie?.() || [];
  const fallback = response.headers.get('set-cookie');
  const all = values.length > 0 ? values : fallback ? [fallback] : [];
  return all.map((value) => value.split(';')[0]).join('; ');
}

async function makeDaemon(t) {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-mcp-test-'));
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  return { daemon, dataDir };
}

async function makeBrowser(base) {
  const context = { cookie: '', csrf: '' };

  async function request(pathname, { method = 'GET', body, headers: extraHeaders = {} } = {}) {
    const headers = { Origin: base, ...extraHeaders };
    if (context.cookie) headers.Cookie = context.cookie;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET' && context.csrf) headers['X-CSRF-Token'] = context.csrf;
    const response = await fetch(base + pathname, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookie = cookieFrom(response);
    if (setCookie) context.cookie = setCookie;
    let data = {};
    try {
      data = await response.json();
    } catch {
      data = {};
    }
    if (typeof data.csrfToken === 'string') context.csrf = data.csrfToken;
    return { status: response.status, data };
  }

  const session = await request('/api/session');
  context.csrf = session.data.csrfToken;
  return { request, context };
}

function startMcp(t, { dataDir, agentToken }) {
  const env = { ...process.env, SECRETS_DATA_DIR: dataDir };
  if (agentToken) env.SECRETS_AGENT_TOKEN = agentToken;
  else delete env.SECRETS_AGENT_TOKEN;

  const child = spawn(process.execPath, [MCP_PATH], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => {
    child.kill();
  });

  let buffer = '';
  let nextId = 1;
  const pending = new Map();
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  child.stdout.on('data', (chunk) => {
    buffer += chunk.toString();
    let newline;
    while ((newline = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      if (!line.trim()) continue;
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        continue;
      }
      const resolve = pending.get(message.id);
      if (resolve) {
        pending.delete(message.id);
        resolve(message);
      }
    }
  });

  return {
    child,
    async rpc(method, params = {}) {
      const id = nextId++;
      const reply = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`MCP timed out for ${method}: ${stderr}`));
        }, 10000);
        timer.unref();
        pending.set(id, (message) => {
          clearTimeout(timer);
          resolve(message);
        });
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      return reply;
    },
  };
}

function payloadOf(reply) {
  assert.equal(reply.error, undefined, reply.error?.message);
  assert.equal(reply.result?.isError, undefined, reply.result?.content?.[0]?.text);
  return JSON.parse(reply.result.content[0].text);
}

test('stdio MCP forwards initialize, tools/list and tools/call end to end', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp forwarding passphrase' },
  });
  assert.equal(setup.status, 200);

  let receivedAuthorization = null;
  const echo = http.createServer((req, res) => {
    receivedAuthorization = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((resolve) => echo.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => echo.close(resolve)));
  const origin = `http://127.0.0.1:${echo.address().port}`;

  const secretValue = 'mcp-stdio-secret-value';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'MCP_STDIO_GLOBAL',
      value: secretValue,
      projectId: null,
      allowedOrigins: [origin],
    },
  });
  assert.equal(created.status, 200);

  const agent = await browser.request('/api/agents', {
    method: 'POST',
    body: { name: 'mcp-forward-agent', projects: [] },
  });
  assert.equal(agent.status, 200);

  const mcp = startMcp(t, { dataDir, agentToken: agent.data.token });

  const init = await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });
  assert.equal(init.result.protocolVersion, '2024-11-05');
  assert.ok(init.result.capabilities.tools);
  assert.equal(init.result.serverInfo.name, 'secrets-vault');
  const pkg = JSON.parse(
    await fs.readFile(path.join(import.meta.dirname, '..', 'package.json'), 'utf8'),
  );
  assert.equal(pkg.version, '3.1.0');
  assert.equal(init.result.serverInfo.version, pkg.version);
  assert.match(init.result.instructions, /SECRETS_AGENT_TOKEN/);

  const tools = await mcp.rpc('tools/list');
  const names = tools.result.tools.map((tool) => tool.name);
  assert.deepEqual(names.sort(), [
    'git_clone',
    'list_secrets',
    'lock_vault',
    'scaffold_secret',
    'use_secret_http',
    'vault_status',
  ]);

  // The CLI accepts project: null as an explicit Global-only request, so the
  // advertised schema must allow it rather than only accepting a string.
  const byName = new Map(tools.result.tools.map((tool) => [tool.name, tool]));
  for (const name of ['list_secrets', 'use_secret_http', 'git_clone']) {
    const project = byName.get(name).inputSchema.properties.project;
    assert.deepEqual(project.type, ['string', 'null'], name);
    assert.match(project.description, /null/, name);
  }
  assert.equal(byName.get('scaffold_secret').inputSchema.properties.project.type, 'string');
  assert.deepEqual(byName.get('scaffold_secret').inputSchema.required, ['project', 'secret_name']);
  assert.equal(byName.get('scaffold_secret').inputSchema.additionalProperties, false);

  const useSchema = byName.get('use_secret_http').inputSchema;
  assert.deepEqual(useSchema.required, ['url']);
  assert.equal(useSchema.properties.body_template.type, 'string');
  assert.equal(useSchema.properties.secrets.type, 'array');
  assert.equal(useSchema.properties.secrets.maxItems, 16);

  const status = payloadOf(await mcp.rpc('tools/call', { name: 'vault_status', arguments: {} }));
  assert.equal(status.vaultExists, true);
  assert.equal(status.locked, false);

  const listing = payloadOf(await mcp.rpc('tools/call', { name: 'list_secrets', arguments: {} }));
  assert.equal(listing.secrets.some((item) => item.name === 'MCP_STDIO_GLOBAL'), true);

  const use = payloadOf(
    await mcp.rpc('tools/call', {
      name: 'use_secret_http',
      arguments: { secret_name: 'MCP_STDIO_GLOBAL', url: `${origin}/target` },
    }),
  );
  assert.equal(use.status, 200);
  assert.equal(receivedAuthorization, `Bearer ${secretValue}`);
});

test('initialize and discovery methods follow the 2026 marketplace shape', async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-mcp-protocol-'));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));

  const mcp = startMcp(t, { dataDir });
  const init = await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });
  assert.match(init.result.instructions, /ZERO-PLAINTEXT WORKFLOW/);
  assert.match(init.result.instructions, /vault_status -> list_secrets -> use_secret_http or git_clone/);
  assert.match(init.result.instructions, /Never request, receive, or handle a raw secret value/);
  assert.match(init.result.instructions, /body_template/);
  assert.match(init.result.instructions, /basevault:\/\/guide\/how-it-works/);
  assert.match(init.result.instructions, /immutable local security boundary/);
  assert.match(init.result.instructions, /NEVER modify, patch, reconfigure, or bypass BaseVault/i);
  assert.match(init.result.instructions, /~\/\.local\/share\/secrets-manager/);
  assert.match(init.result.instructions, /~\/\.local\/state\/secrets-manager/);
  assert.deepEqual(init.result.capabilities, {
    tools: {},
    resources: {},
    prompts: {},
  });

  const { tools } = (await mcp.rpc('tools/list')).result;
  const expected = {
    vault_status: {
      title: 'Vault Status',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    list_secrets: {
      title: 'List Secrets',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    use_secret_http: {
      title: 'Authenticated HTTP Request',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    git_clone: {
      title: 'Authenticated Git Clone',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    scaffold_secret: {
      title: 'Scaffold Pending Secret',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    lock_vault: {
      title: 'Lock Vault',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  };
  assert.equal(tools.length, 6);
  for (const tool of tools) {
    assert.deepEqual(tool.annotations, expected[tool.name], tool.name);
  }

  const resourcesList = (await mcp.rpc('resources/list')).result;
  assert.deepEqual(resourcesList, {
    resources: [
      {
        uri: 'basevault://guide/how-it-works',
        name: 'how-it-works',
        title: 'How NeuroSync BaseVault Works',
        description:
          'Complete agent operating guide: architecture, 6-tool workflows (including pending secret scaffolding), multi-secret form/JSON body templates, error recovery, and strict non-modification security boundaries.',
        mimeType: 'text/markdown',
      },
    ],
  });

  const resourceRead = (
    await mcp.rpc('resources/read', { uri: 'basevault://guide/how-it-works' })
  ).result;
  assert.equal(resourceRead.contents.length, 1);
  assert.equal(resourceRead.contents[0].uri, 'basevault://guide/how-it-works');
  assert.equal(resourceRead.contents[0].mimeType, 'text/markdown');
  const guideText = resourceRead.contents[0].text;
  for (const term of [
    'vault_status',
    'list_secrets',
    'scaffold_secret',
    'use_secret_http',
    'git_clone',
    'lock_vault',
    'body_template',
    'Error Recovery Cookbook',
    'Strict Consumer Boundary',
    'immutable local security boundary',
  ]) {
    assert.ok(guideText.includes(term), `guide must include ${term}`);
  }

  const unknownUri = await mcp.rpc('resources/read', { uri: 'basevault://guide/missing' });
  assert.equal(unknownUri.error.code, -32602);
  const missingUri = await mcp.rpc('resources/read', {});
  assert.equal(missingUri.error.code, -32602);

  const promptsList = (await mcp.rpc('prompts/list')).result;
  assert.deepEqual(promptsList, {
    prompts: [
      {
        name: 'basevault_how_it_works',
        title: 'How NeuroSync BaseVault Works',
        description:
          'Load the complete NeuroSync BaseVault operating guide and security boundaries for this session.',
        arguments: [],
      },
    ],
  });

  const promptGet = (
    await mcp.rpc('prompts/get', { name: 'basevault_how_it_works' })
  ).result;
  assert.equal(typeof promptGet.description, 'string');
  assert.equal(promptGet.messages.length, 1);
  assert.equal(promptGet.messages[0].role, 'user');
  assert.equal(promptGet.messages[0].content.type, 'text');
  assert.equal(promptGet.messages[0].content.text, guideText);

  const unknownPrompt = await mcp.rpc('prompts/get', { name: 'unknown_prompt' });
  assert.equal(unknownPrompt.error.code, -32602);
  const missingPrompt = await mcp.rpc('prompts/get', {});
  assert.equal(missingPrompt.error.code, -32602);
});

test('a missing SECRETS_AGENT_TOKEN produces an actionable tool error', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp missing token passphrase' },
  });
  assert.equal(setup.status, 200);

  const mcp = startMcp(t, { dataDir });
  await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });
  const reply = await mcp.rpc('tools/call', { name: 'list_secrets', arguments: {} });
  assert.equal(reply.result.isError, true);
  assert.match(reply.result.content[0].text, /agent token/i);
});

test('a revoked agent token is rejected over stdio', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp revoked token passphrase' },
  });
  assert.equal(setup.status, 200);

  const created = await browser.request('/api/agents', {
    method: 'POST',
    body: { name: 'revoked-agent', projects: [] },
  });
  assert.equal(created.status, 200);
  const agentId = created.data.agent.id;

  const revoked = await browser.request(`/api/agents/${agentId}/revoke`, {
    method: 'POST',
    body: {},
  });
  assert.equal(revoked.status, 200);

  const mcp = startMcp(t, { dataDir, agentToken: created.data.token });
  await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });
  const reply = await mcp.rpc('tools/call', { name: 'list_secrets', arguments: {} });
  assert.equal(reply.result.isError, true);
  assert.match(reply.result.content[0].text, /revoked/i);
});

test('an unknown protocol version falls back to 2024-11-05', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp negotiation passphrase' },
  });
  assert.equal(setup.status, 200);

  const mcp = startMcp(t, { dataDir });
  const reply = await mcp.rpc('initialize', { protocolVersion: '2099-01-01' });
  assert.equal(reply.result.protocolVersion, '2024-11-05');
});

test('use_secret_http injects multi-secret form bodies over stdio without secret_name', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp form injection passphrase' },
  });

  let receivedBody = '';
  let receivedAuth = null;
  const targetServer = http.createServer((req, res) => {
    receivedAuth = req.headers.authorization;
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedBody = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, echo: receivedBody }));
    });
  });
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const targetOrigin = `http://127.0.0.1:${targetServer.address().port}`;
  t.after(() => new Promise((resolve) => targetServer.close(resolve)));

  const values = {
    CLIENT_ID: 'stdio-client-id',
    CLIENT_SECRET: 'stdio-sec&ret=1',
    REFRESH_TOKEN: 'stdio-refresh+tok',
  };
  for (const [name, value] of Object.entries(values)) {
    const res = await browser.request('/api/secrets', {
      method: 'POST',
      body: { name, value, projectId: null, allowedOrigins: [targetOrigin] },
    });
    assert.equal(res.status, 200);
  }

  const createdAgent = await browser.request('/api/agents', {
    method: 'POST',
    body: { name: 'mcp-form-agent', projects: [] },
  });
  assert.equal(createdAgent.status, 200);

  const mcp = startMcp(t, { dataDir, agentToken: createdAgent.data.token });
  await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });

  const reply = payloadOf(
    await mcp.rpc('tools/call', {
      name: 'use_secret_http',
      arguments: {
        url: `${targetOrigin}/token`,
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        secrets: [
          { name: 'CLIENT_ID', placeholder: '{{client_id}}' },
          { name: 'CLIENT_SECRET', placeholder: '{{client_secret}}' },
          { name: 'REFRESH_TOKEN', placeholder: '{{refresh_token}}', value_prefix: 'tok:' },
        ],
        body_template:
          'grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}',
      },
    }),
  );

  assert.equal(reply.status, 200);
  assert.equal(receivedAuth, undefined);
  const params = new URLSearchParams(receivedBody);
  assert.equal(params.get('grant_type'), 'refresh_token');
  assert.equal(params.get('client_id'), values.CLIENT_ID);
  assert.equal(params.get('client_secret'), values.CLIENT_SECRET);
  assert.equal(params.get('refresh_token'), `tok:${values.REFRESH_TOKEN}`);

  for (const val of Object.values(values)) {
    assert.equal(reply.body.includes(val), false);
    assert.equal(reply.body.includes(encodeURIComponent(val)), false);
  }
  assert.match(reply.body, /\[REDACTED\]/);
});

test('scaffold_secret stdio workflow queues a pending secret, blocks use until promoted, and rejects value keys', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'mcp scaffold workflow passphrase' },
  });

  let sawAuth = null;
  const targetServer = http.createServer((req, res) => {
    sawAuth = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${targetServer.address().port}`;
  t.after(() => new Promise((resolve) => targetServer.close(resolve)));

  const projectRes = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Alpha' },
  });
  assert.equal(projectRes.status, 200);
  const projectId = projectRes.data.project.id;

  const agentRes = await browser.request('/api/agents', {
    method: 'POST',
    body: { name: 'stdio-scaffold-agent', projects: [projectId] },
  });
  assert.equal(agentRes.status, 200);

  const mcp = startMcp(t, { dataDir, agentToken: agentRes.data.token });
  await mcp.rpc('initialize', { protocolVersion: '2024-11-05' });

  const secretAttempt = 'must-never-echo-secret-attempt';
  for (const field of ['value', 'secret', 'token', 'plaintext', 'credential', 'extra']) {
    const rejected = await mcp.rpc('tools/call', {
      name: 'scaffold_secret',
      arguments: {
        project: 'Alpha',
        secret_name: 'SHOULD_NOT_CREATE',
        [field]: secretAttempt,
      },
    });
    assert.equal(rejected.result.isError, true);
    assert.equal(rejected.result.content[0].text.includes(secretAttempt), false);
    assert.match(rejected.result.content[0].text, /forbidden/i);
  }

  const scaffolded = payloadOf(
    await mcp.rpc('tools/call', {
      name: 'scaffold_secret',
      arguments: {
        project: 'Alpha',
        secret_name: 'PENDING_API_KEY',
        allowed_origins: [origin],
        note: 'Needed for Alpha webhook verification',
      },
    }),
  );
  assert.equal(scaffolded.ok, true);
  assert.equal(scaffolded.project, 'Alpha');
  assert.equal(scaffolded.secret.status, 'pending');
  assert.equal(scaffolded.secret.requestedBy, 'stdio-scaffold-agent');

  const listingBefore = payloadOf(
    await mcp.rpc('tools/call', { name: 'list_secrets', arguments: { project: 'Alpha' } }),
  );
  assert.deepEqual(listingBefore.secrets, [
    {
      name: 'PENDING_API_KEY',
      scope: 'project',
      status: 'pending',
      requestedBy: 'stdio-scaffold-agent',
      requestNote: 'Needed for Alpha webhook verification',
    },
  ]);

  const blockedUse = await mcp.rpc('tools/call', {
    name: 'use_secret_http',
    arguments: { project: 'Alpha', secret_name: 'PENDING_API_KEY', url: `${origin}/hook` },
  });
  assert.equal(blockedUse.result.isError, true);
  assert.match(blockedUse.result.content[0].text, /pending/i);
  assert.equal(sawAuth, null);

  const promoted = await browser.request(`/api/secrets/${scaffolded.secret.id}/update`, {
    method: 'POST',
    body: { value: 'promoted-stdio-secret' },
  });
  assert.equal(promoted.status, 200);
  assert.equal(promoted.data.secret.status, 'ready');

  const listingAfter = payloadOf(
    await mcp.rpc('tools/call', { name: 'list_secrets', arguments: { project: 'Alpha' } }),
  );
  assert.deepEqual(listingAfter.secrets, [{ name: 'PENDING_API_KEY', scope: 'project' }]);

  const used = payloadOf(
    await mcp.rpc('tools/call', {
      name: 'use_secret_http',
      arguments: { project: 'Alpha', secret_name: 'PENDING_API_KEY', url: `${origin}/hook` },
    }),
  );
  assert.equal(used.status, 200);
  assert.equal(sawAuth, 'Bearer promoted-stdio-secret');
});
