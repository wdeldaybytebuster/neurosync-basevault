import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startDaemon } from '../src/daemon.mjs';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function makeDaemon(t, options = {}) {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-audit-test-'));
  const daemon = await startDaemon({ dataDir, ...options });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  return { daemon, dataDir };
}

function cookieFrom(response) {
  const values = response.headers.getSetCookie?.() || [];
  const fallback = response.headers.get('set-cookie');
  const all = values.length > 0 ? values : fallback ? [fallback] : [];
  return all.map((value) => value.split(';')[0]).join('; ');
}

async function makeBrowser(base) {
  const context = { cookie: '', csrf: '' };

  async function request(pathname, { method = 'GET', body, csrf, origin = base, headers: extraHeaders = {} } = {}) {
    const headers = {};
    if (origin) headers.Origin = origin;
    if (context.cookie) headers.Cookie = context.cookie;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET') {
      const token = csrf === undefined ? context.csrf : csrf;
      if (token) headers['X-CSRF-Token'] = token;
    }
    Object.assign(headers, extraHeaders);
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
    return { status: response.status, data, headers: response.headers };
  }

  const session = await request('/api/session');
  context.csrf = session.data.csrfToken;
  return { request, context };
}

async function mcpRequest(daemon, pathname, { method = 'POST', body, agent } = {}) {
  const response = await fetch(`${daemon.url}/mcp-api/${pathname}`, {
    method,
    headers: {
      Authorization: `Bearer ${daemon.token}`,
      ...(agent ? { 'X-Secrets-Agent': agent } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try {
    data = await response.json();
  } catch {
    data = {};
  }
  return { status: response.status, data };
}

async function createAgent(browser, name, projects = []) {
  const created = await browser.request('/api/agents', {
    method: 'POST',
    body: { name, projects },
  });
  assert.equal(created.status, 200);
  return { id: created.data.agent.id, token: created.data.token };
}

test('audit.log rotates to a single .1 generation at the cap', async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-audit-rotate-'));
  // Pre-fill the audit log beyond the configured cap.
  await fs.writeFile(path.join(dataDir, 'audit.log'), 'x'.repeat(4));
  const daemon = await startDaemon({ dataDir, auditMaxBytes: 1 });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await sleep(300);

  const archived = await fs.readFile(path.join(dataDir, 'audit.log.1'), 'utf8');
  assert.equal(archived, 'xxxx');
  const current = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.ok(current.trim().startsWith('{'));
  assert.equal(current.trim().split('\n').length, 1);
  const entries = current.trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(entries.length, 1);
  assert.equal(entries[0].event, 'daemon_start');
});

test('mcp_use audit records origin, status, durationMs, and agent, never the secret', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'audit origin test passphrase' },
  });
  assert.equal(setup.status, 200);

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Alpha' },
  });
  assert.equal(project.status, 200);

  const echoServer = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => echoServer.close(resolve)));
  const destination = `http://127.0.0.1:${echoServer.address().port}`;

  const secretValue = 'audit-use-secret-value-never-logged';
  const secret = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'AUDIT_USE_SECRET',
      value: secretValue,
      projectId: null,
      allowedOrigins: [destination],
    },
  });
  assert.equal(secret.status, 200);

  const agent = await createAgent(browser, 'audit-agent', []);

  const useResult = await mcpRequest(daemon, 'use', {
    method: 'POST',
    body: { name: 'AUDIT_USE_SECRET', url: `${destination}/target` },
    agent: agent.token,
  });
  assert.equal(useResult.status, 200);

  await sleep(200);
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(rawAudit.includes(secretValue), false);
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const useEntry = entries.find((entry) => entry.event === 'mcp_use');
  assert.ok(useEntry, 'expected a mcp_use audit entry');
  assert.equal(useEntry.origin, destination);
  assert.equal(useEntry.status, useResult.data.status);
  assert.equal(typeof useEntry.durationMs, 'number');
  assert.ok(useEntry.durationMs >= 0);
  assert.equal(useEntry.agent, 'audit-agent');
  assert.equal(useEntry.name, 'AUDIT_USE_SECRET');
  assert.equal(useEntry.project, null);
});

test('a failed mcp_use is audited with metadata and an error code, never the secret', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  const secretValue = 'failed-use-secret-value-never-logged';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'FAILED_USE_KEY',
      value: secretValue,
      projectId: null,
      allowedOrigins: ['https://example.com'],
    },
  });
  assert.equal(created.status, 200);
  const agent = await createAgent(browser, 'failed-use-agent', []);

  // Host is a forbidden carrier, so resolution succeeds and the request
  // validation fails with a deterministic OutboundError code.
  const failed = await mcpRequest(daemon, 'use', {
    body: { name: 'FAILED_USE_KEY', url: 'https://example.com/', headerName: 'Host' },
    agent: agent.token,
  });
  assert.equal(failed.status, 400);

  await sleep(200);
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(rawAudit.includes(secretValue), false);
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const failedEntry = entries.find((entry) => entry.event === 'mcp_use_failed');
  assert.ok(failedEntry, 'expected a mcp_use_failed audit entry');
  assert.equal(failedEntry.project, null);
  assert.equal(failedEntry.name, 'FAILED_USE_KEY');
  assert.equal(failedEntry.origin, 'https://example.com');
  assert.equal(failedEntry.agent, 'failed-use-agent');
  assert.equal(failedEntry.code, 'OUTBOUND');
  assert.equal(typeof failedEntry.durationMs, 'number');
  assert.equal(entries.some((entry) => entry.event === 'mcp_use'), false);
});

test('a GCM failure locks the daemon vault and audits the integrity event', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  const secretValue = 'integrity-daemon-secret-value';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'INTEGRITY_DAEMON_KEY',
      value: secretValue,
      projectId: null,
      allowedOrigins: ['https://example.com'],
    },
  });
  assert.equal(created.status, 200);
  const agent = await createAgent(browser, 'integrity-agent', []);

  const secret = daemon.vault.data.secrets.find((item) => item.name === 'INTEGRITY_DAEMON_KEY');
  secret.ciphertext = Buffer.from('tampered-ciphertext').toString('base64');

  const failed = await mcpRequest(daemon, 'use', {
    body: { name: 'INTEGRITY_DAEMON_KEY', url: 'https://example.com/' },
    agent: agent.token,
  });
  assert.equal(failed.status, 500);
  assert.equal(failed.data.code, 'CORRUPT');
  assert.equal(daemon.vault.isUnlocked, false);

  await sleep(200);
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(rawAudit.includes(secretValue), false);
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const integrityEntry = entries.find((entry) => entry.event === 'vault_integrity_failure');
  assert.ok(integrityEntry, 'expected a vault_integrity_failure audit entry');
  assert.equal(integrityEntry.secretId, secret.id);
  assert.equal(integrityEntry.name, 'INTEGRITY_DAEMON_KEY');
  assert.equal(integrityEntry.projectId, null);

  // The failed call is audited too, without the plaintext.
  const failedEntry = entries.find((entry) => entry.event === 'mcp_use_failed');
  assert.ok(failedEntry, 'expected a mcp_use_failed audit entry');
  assert.equal(failedEntry.code, 'CORRUPT');
});

test('git_clone audits the attempt and failure without the secret', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  const tokenValue = 'git-audit-token-value-never-logged';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'GIT_AUDIT_TOKEN',
      value: tokenValue,
      projectId: null,
      allowedOrigins: ['https://127.0.0.1:1'],
    },
  });
  assert.equal(created.status, 200);
  const agent = await createAgent(browser, 'git-audit-agent', []);

  const destination = path.join(os.tmpdir(), `secrets-git-audit-${Date.now()}`);
  t.after(() => fs.rm(destination, { recursive: true, force: true }));
  const failed = await mcpRequest(daemon, 'git-clone', {
    body: {
      name: 'GIT_AUDIT_TOKEN',
      repo_url: 'https://127.0.0.1:1/acme/private.git',
      destination,
    },
    agent: agent.token,
  });
  assert.equal(failed.status, 400);

  await sleep(200);
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(rawAudit.includes(tokenValue), false);
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const attempt = entries.find((entry) => entry.event === 'mcp_git_clone');
  const failure = entries.find((entry) => entry.event === 'mcp_git_clone_failed');
  assert.ok(attempt, 'expected a mcp_git_clone audit entry');
  assert.ok(failure, 'expected a mcp_git_clone_failed audit entry');
  for (const entry of [attempt, failure]) {
    assert.equal(entry.project, null);
    assert.equal(entry.name, 'GIT_AUDIT_TOKEN');
    assert.equal(entry.origin, 'https://127.0.0.1:1');
    assert.equal(entry.agent, 'git-audit-agent');
  }
});
