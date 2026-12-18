import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startDaemon } from '../src/daemon.mjs';

function cookieFrom(response) {
  const values = response.headers.getSetCookie?.() || [];
  const fallback = response.headers.get('set-cookie');
  const all = values.length > 0 ? values : fallback ? [fallback] : [];
  return all.map((value) => value.split(';')[0]).join('; ');
}

async function makeDaemon(t, options = {}) {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-daemon-test-'));
  const daemon = await startDaemon({ dataDir, ...options });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  return { daemon, dataDir };
}

async function makeBrowser(base) {
  const context = { cookie: '', csrf: '' };

  async function request(
    pathname,
    { method = 'GET', body, csrf, origin = base, headers: extraHeaders = {} } = {},
  ) {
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

test('daemon end-to-end: agent tokens, scoping, allowlists, locking, vault immutability', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);

  const session = await browser.request('/api/session');
  assert.equal(session.data.exists, false);

  const noVaultList = await mcpRequest(daemon, 'list', { body: { project: 'Alpha' } });
  assert.equal(noVaultList.status, 409);
  assert.match(noVaultList.data.error, /No vault/i);

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'keycode' },
  });
  assert.equal(setup.status, 200);
  assert.match(setup.data.keyCode, /^SVK1-/);
  assert.deepEqual(setup.data.methods, ['keycode']);

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Alpha' },
  });
  assert.equal(project.status, 200);
  const projectId = project.data.project.id;

  const secretValue = 'agent-must-never-see-this-value';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'ECHO_KEY', value: secretValue, projectId },
  });
  assert.equal(created.status, 200);

  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'GLOBAL_KEY', value: 'global-value', projectId: null },
  });

  const vaultView = await browser.request('/api/vault');
  assert.equal(vaultView.status, 200);
  assert.equal(JSON.stringify(vaultView.data).includes(secretValue), false);
  assert.equal(vaultView.data.projects[0].name, 'Alpha');

  const rawVault = await fs.readFile(path.join(dataDir, 'vault.json'), 'utf8');
  assert.equal(rawVault.includes(secretValue), false);
  assert.equal(rawVault.includes(setup.data.keyCode), false);
  assert.equal(rawVault.includes('"ciphertext"'), true);
  assert.equal(rawVault.includes('"metaMac"'), true);

  const vaultMode = await fs.stat(path.join(dataDir, 'vault.json'));
  assert.equal(vaultMode.mode & 0o777, 0o600);
  const discoveryMode = await fs.stat(path.join(dataDir, 'daemon.json'));
  assert.equal(discoveryMode.mode & 0o777, 0o600);

  const agent = await createAgent(browser, 'e2e-agent', [projectId]);

  const noAgent = await mcpRequest(daemon, 'list', { body: { project: 'Alpha' } });
  assert.equal(noAgent.status, 401);
  assert.equal(noAgent.data.code, 'AGENT_UNAUTHORIZED');

  const bogusAgent = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: 'sva_0000000000000000_not-a-real-token-value',
  });
  assert.equal(bogusAgent.status, 401);

  const listing = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: agent.token,
  });
  assert.equal(listing.status, 200);
  assert.deepEqual(
    listing.data.secrets.map((item) => `${item.name}:${item.scope}`),
    ['ECHO_KEY:project', 'GLOBAL_KEY:global'],
  );
  assert.equal(JSON.stringify(listing.data).includes(secretValue), false);

  let receivedAuthorization = null;
  const echoServer = http.createServer((req, res) => {
    receivedAuthorization = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ authorization: req.headers.authorization }));
  });
  await new Promise((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => echoServer.close(resolve)));
  const echoPort = echoServer.address().port;
  const destination = `http://127.0.0.1:${echoPort}`;

  const deniedUse = await mcpRequest(daemon, 'use', {
    body: {
      project: 'Alpha',
      name: 'ECHO_KEY',
      url: `${destination}/target`,
    },
    agent: agent.token,
  });
  assert.equal(deniedUse.status, 403);
  assert.match(deniedUse.data.error, /not allowed/i);
  assert.equal(receivedAuthorization, null);

  const setDestination = await browser.request(
    `/api/secrets/${created.data.secret.id}/update`,
    {
      method: 'POST',
      body: { allowedOrigins: [destination] },
    },
  );
  assert.equal(setDestination.status, 200);
  assert.deepEqual(setDestination.data.secret.allowedOrigins, [destination]);

  // An agent call must never rewrite the authoritative vault file. Usage data
  // lives in usage.json only.
  const vaultBeforeAgentCalls = await fs.readFile(path.join(dataDir, 'vault.json'));

  const statusForAgent = await mcpRequest(daemon, 'status', {
    method: 'GET',
    agent: agent.token,
  });
  assert.equal(statusForAgent.status, 200);
  assert.equal(statusForAgent.data.locked, false);
  assert.equal(statusForAgent.data.agent.name, 'e2e-agent');

  const useResult = await mcpRequest(daemon, 'use', {
    body: {
      project: 'Alpha',
      name: 'ECHO_KEY',
      url: `${destination}/target`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"hello":"world"}',
    },
    agent: agent.token,
  });
  assert.equal(useResult.status, 200);
  assert.equal(receivedAuthorization, `Bearer ${secretValue}`);
  assert.equal(useResult.data.status, 200);
  assert.equal(JSON.stringify(useResult.data).includes(secretValue), false);
  assert.match(useResult.data.body, /\[REDACTED\]/);

  assert.deepEqual(await fs.readFile(path.join(dataDir, 'vault.json')), vaultBeforeAgentCalls);

  const retrieveGone = await mcpRequest(daemon, 'retrieve', {
    body: { project: 'Alpha', name: 'ECHO_KEY' },
  });
  assert.equal(retrieveGone.status, 404);

  const revealWithoutToken = await browser.request(
    `/api/secrets/${created.data.secret.id}/reveal`,
    {
      method: 'POST',
      body: {},
    },
  );
  assert.equal(revealWithoutToken.status, 401);
  assert.equal(revealWithoutToken.data.code, 'STEP_UP_REQUIRED');

  const mcpUnlockGone = await mcpRequest(daemon, 'unlock', {
    body: { method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(mcpUnlockGone.status, 404);

  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(audit.includes(secretValue), false);
  assert.equal(audit.includes(setup.data.keyCode), false);

  const locked = await mcpRequest(daemon, 'lock', { body: {} });
  assert.equal(locked.status, 200);

  const statusLocked = await mcpRequest(daemon, 'status', { method: 'GET' });
  assert.equal(statusLocked.data.locked, true);

  const listWhileLocked = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: agent.token,
  });
  assert.equal(listWhileLocked.status, 401);
  assert.match(listWhileLocked.data.error, /locked/i);

  const unlock = await browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(unlock.status, 200);

  const listAfterUnlock = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: agent.token,
  });
  assert.equal(listAfterUnlock.status, 200);

  const wrongOrigin = await browser.request('/api/projects', {
    method: 'POST',
    origin: 'http://evil.example',
    body: { name: 'Evil' },
  });
  assert.equal(wrongOrigin.status, 403);

  const noCsrf = await browser.request('/api/projects', {
    method: 'POST',
    csrf: '',
    body: { name: 'NoCsrf' },
  });
  assert.equal(noCsrf.status, 403);

  const deleteProject = await browser.request(`/api/projects/${projectId}/delete`, {
    method: 'POST',
    body: {},
  });
  assert.equal(deleteProject.status, 200);
  assert.equal(deleteProject.data.movedSecrets, 1);

  const afterDeleteView = await browser.request('/api/vault');
  const movedSecret = afterDeleteView.data.secrets.find((item) => item.name === 'ECHO_KEY');
  assert.equal(movedSecret.projectId, null);

  // The deleted project id was pruned from the agent's project list, so a
  // Global-only call (no project argument) still works and a specific project
  // that was never granted is refused.
  const globalList = await mcpRequest(daemon, 'list', { body: {}, agent: agent.token });
  assert.equal(globalList.status, 200);
  assert.equal(globalList.data.project, null);
  assert.deepEqual(
    globalList.data.secrets.map((item) => item.name),
    ['ECHO_KEY', 'GLOBAL_KEY'],
  );

  // Omitting project, passing null, and passing "global" all mean Global-only.
  for (const project of [null, 'global']) {
    const variant = await mcpRequest(daemon, 'list', {
      body: { project },
      agent: agent.token,
    });
    assert.equal(variant.status, 200, JSON.stringify(variant.data));
    assert.equal(variant.data.project, null);
    assert.deepEqual(
      variant.data.secrets.map((item) => item.name),
      ['ECHO_KEY', 'GLOBAL_KEY'],
    );
  }

  await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'AfterDelete' },
  });
  const notGranted = await mcpRequest(daemon, 'list', {
    body: { project: 'AfterDelete' },
    agent: agent.token,
  });
  assert.equal(notGranted.status, 403);
  assert.equal(notGranted.data.code, 'PROJECT_NOT_ALLOWED');

  const globalUse = await mcpRequest(daemon, 'use', {
    body: {
      name: 'ECHO_KEY',
      url: `${destination}/after-delete`,
    },
    agent: agent.token,
  });
  assert.equal(globalUse.status, 200);
});

test('the daemon key persists until an explicit lock while the browser steps up separately', async (t) => {
  const { daemon } = await makeDaemon(t, { uiIdleMs: 500 });
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'keycode' },
  });
  assert.equal(setup.status, 200);

  const { token: agentToken } = await daemon.vault.createAgent({
    name: 'background-agent',
    projects: [],
  });

  const before = await mcpRequest(daemon, 'status', { method: 'GET', agent: agentToken });
  assert.equal(before.data.locked, false);

  await new Promise((resolve) => setTimeout(resolve, 800));

  // No inactivity auto-lock: the daemon keeps the key until told otherwise.
  const stillOpen = await mcpRequest(daemon, 'status', { method: 'GET', agent: agentToken });
  assert.equal(stillOpen.data.locked, false);

  // The browser session itself has expired and must step up.
  const stale = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Late' },
  });
  assert.equal(stale.status, 401);
  assert.equal(stale.data.code, 'STEP_UP_REQUIRED');

  const wrongStepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' },
  });
  assert.equal(wrongStepUp.status, 401);

  const stepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(stepUp.status, 200);
  assert.equal(stepUp.data.stepUpRequired, false);

  const allowed = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Late' },
  });
  assert.equal(allowed.status, 200);

  const sessionLock = await browser.request('/api/session/lock', {
    method: 'POST',
    body: {},
  });
  assert.equal(sessionLock.status, 200);

  const managementAfterSessionLock = await browser.request('/api/vault');
  assert.equal(managementAfterSessionLock.status, 401);
  assert.equal(managementAfterSessionLock.data.code, 'STEP_UP_REQUIRED');

  // Locking the UI session must not touch the daemon key.
  const agentStillWorks = await mcpRequest(daemon, 'status', {
    method: 'GET',
    agent: agentToken,
  });
  assert.equal(agentStillWorks.data.locked, false);

  const stepUpAgain = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(stepUpAgain.status, 200);

  const locked = await mcpRequest(daemon, 'lock', { body: {} });
  assert.equal(locked.status, 200);

  const afterLock = await mcpRequest(daemon, 'status', { method: 'GET', agent: agentToken });
  assert.equal(afterLock.data.locked, true);

  const managementWhileLocked = await browser.request('/api/vault');
  assert.equal(managementWhileLocked.status, 401);
  assert.equal(managementWhileLocked.data.code, 'LOCKED');
});

test('step-up attempts are rate limited per session and globally', async (t) => {
  const { daemon } = await makeDaemon(t, {
    unlockMaxFailures: 2,
    unlockGlobalMaxFailures: 3,
  });
  const first = await makeBrowser(daemon.url);
  const second = await makeBrowser(daemon.url);
  const setup = await first.request('/api/setup', {
    method: 'POST',
    body: { method: 'keycode' },
  });
  const wrong = { method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' };

  assert.equal((await first.request('/api/unlock', { method: 'POST', body: wrong })).status, 401);
  assert.equal((await first.request('/api/unlock', { method: 'POST', body: wrong })).status, 401);
  assert.equal((await first.request('/api/unlock', { method: 'POST', body: wrong })).status, 429);

  // The global cap is shared across sessions: session two has only one failure
  // but reaches the third global failure, so the next attempt is refused.
  assert.equal((await second.request('/api/unlock', { method: 'POST', body: wrong })).status, 401);
  assert.equal((await second.request('/api/unlock', { method: 'POST', body: wrong })).status, 429);

  // Even the correct credential is refused while the limiter is active.
  const correct = {
    method: 'keycode',
    credential: setup.data.keyCode,
  };
  assert.equal((await second.request('/api/unlock', { method: 'POST', body: correct })).status, 429);
});

test('reveal is browser-only, single-use, purpose-bound, and leaves no plaintext behind', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'keycode' },
  });
  assert.equal(setup.status, 200);

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Reveal' },
  });
  const projectId = project.data.project.id;
  const secretValue = 'reveal-only-plaintext-value';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'REVEAL_KEY', value: secretValue, projectId },
  });
  assert.equal(created.status, 200);
  const secretId = created.data.secret.id;

  const session = await browser.request('/api/session');
  assert.equal(session.data.revealWindowMs, 120000);

  const missing = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
  });
  assert.equal(missing.status, 401);
  assert.equal(missing.data.code, 'STEP_UP_REQUIRED');

  // A token minted for management is not valid for reveal.
  const manageStepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(manageStepUp.status, 200);
  assert.equal(typeof manageStepUp.data.stepUpToken, 'string');
  const wrongPurpose = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': manageStepUp.data.stepUpToken },
  });
  assert.equal(wrongPurpose.status, 403);
  assert.equal(wrongPurpose.data.code, 'STEP_UP_INVALID');

  // A failed verification mints nothing.
  const badStepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: {
      purpose: 'reveal',
      method: 'keycode',
      credential: 'SVK1-0000-0000-0000-0000',
    },
  });
  assert.equal(badStepUp.status, 401);
  assert.equal(badStepUp.data.stepUpToken, undefined);

  const revealStepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(revealStepUp.status, 200);
  const stepUpToken = revealStepUp.data.stepUpToken;
  assert.equal(typeof stepUpToken, 'string');
  assert.ok(new Date(revealStepUp.data.expiresAt).getTime() > Date.now());

  // Origin, Sec-Fetch-Site, session cookie, and per-session binding are all
  // enforced before the token is consumed.
  const wrongOrigin = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    origin: 'http://evil.example',
    headers: { 'X-Step-Up-Token': stepUpToken },
  });
  assert.equal(wrongOrigin.status, 403);

  const crossSite = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUpToken, 'Sec-Fetch-Site': 'cross-site' },
  });
  assert.equal(crossSite.status, 403);

  const noCookie = await fetch(`${daemon.url}/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    headers: {
      Origin: daemon.url,
      'Content-Type': 'application/json',
      'X-CSRF-Token': browser.context.csrf,
      'X-Step-Up-Token': stepUpToken,
    },
    body: '{}',
  });
  assert.equal(noCookie.status, 401);

  // A reveal token belongs to the session that minted it.
  const otherBrowser = await makeBrowser(daemon.url);
  const foreignSession = await otherBrowser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUpToken },
  });
  assert.equal(foreignSession.status, 403);

  // CSRF is checked before the token is consumed, so a missing CSRF header
  // cannot burn a valid token.
  const noCsrf = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    csrf: '',
    headers: { 'X-Step-Up-Token': stepUpToken },
  });
  assert.equal(noCsrf.status, 403);

  const revealed = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUpToken },
  });
  assert.equal(revealed.status, 200);
  assert.deepEqual(revealed.data, {
    name: 'REVEAL_KEY',
    projectId,
    value: secretValue,
    expiresAt: revealStepUp.data.expiresAt,
  });
  assert.equal(revealed.headers.get('cache-control'), 'no-store');

  // The token is consumed before the value is returned.
  const reused = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUpToken },
  });
  assert.equal(reused.status, 403);
  assert.equal(reused.data.code, 'STEP_UP_INVALID');

  // Metadata surfaces, the vault file, and the audit log never carry the value.
  const vaultView = await browser.request('/api/vault');
  assert.equal(JSON.stringify(vaultView.data).includes(secretValue), false);
  const agent = await createAgent(browser, 'reveal-agent', [projectId]);
  const listing = await mcpRequest(daemon, 'list', {
    body: { project: 'Reveal' },
    agent: agent.token,
  });
  assert.equal(listing.status, 200);
  assert.equal(JSON.stringify(listing.data).includes(secretValue), false);
  const rawVault = await fs.readFile(path.join(dataDir, 'vault.json'), 'utf8');
  assert.equal(rawVault.includes(secretValue), false);

  // A pending reveal token does not survive a UI lock.
  const beforeSessionLock = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(beforeSessionLock.status, 200);
  const sessionLockedToken = beforeSessionLock.data.stepUpToken;
  const sessionLock = await browser.request('/api/session/lock', {
    method: 'POST',
    body: {},
  });
  assert.equal(sessionLock.status, 200);
  const afterSessionLock = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': sessionLockedToken },
  });
  assert.equal(afterSessionLock.status, 403);

  // A pending reveal token does not survive a vault lock either. Re-establish
  // management step-up first because /api/session/lock cleared it.
  const manageAgain = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(manageAgain.status, 200);
  const beforeVaultLock = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(beforeVaultLock.status, 200);
  const vaultLockedToken = beforeVaultLock.data.stepUpToken;
  const lock = await browser.request('/api/lock', { method: 'POST', body: {} });
  assert.equal(lock.status, 200);
  assert.equal(lock.data.locked, true);
  const afterVaultLock = await browser.request(`/api/secrets/${secretId}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': vaultLockedToken },
  });
  assert.equal(afterVaultLock.status, 403);

  // Reveal is physically absent from the MCP surface.
  const mcpReveal = await mcpRequest(daemon, 'reveal', { body: { id: secretId } });
  assert.equal(mcpReveal.status, 404);

  await new Promise((resolve) => setTimeout(resolve, 100));
  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.match(audit, /"event":"secret_reveal"/);
  assert.match(audit, /"name":"REVEAL_KEY"/);
  assert.equal(audit.includes(secretValue), false);
  assert.equal(audit.includes(stepUpToken), false);
  assert.equal(audit.includes(sessionLockedToken), false);
  assert.equal(audit.includes(vaultLockedToken), false);
});

test('an expired reveal token is rejected', async (t) => {
  const { daemon } = await makeDaemon(t, { revealWindowMs: 150 });
  const browser = await makeBrowser(daemon.url);
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'keycode' },
  });
  assert.equal(setup.status, 200);
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'SHORT_LIVED', value: 'short-lived-value', projectId: null },
  });
  assert.equal(created.status, 200);

  const session = await browser.request('/api/session');
  assert.equal(session.data.revealWindowMs, 150);

  const stepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'keycode', credential: setup.data.keyCode },
  });
  assert.equal(stepUp.status, 200);

  await new Promise((resolve) => setTimeout(resolve, 250));
  const expired = await browser.request(`/api/secrets/${created.data.secret.id}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUp.data.stepUpToken },
  });
  assert.equal(expired.status, 403);
  assert.equal(expired.data.code, 'STEP_UP_INVALID');
});

test('agent tokens are project-scoped, global-only by default, and revocable', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  const alpha = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Alpha' },
  });
  const beta = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Beta' },
  });

  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'ALPHA_KEY', value: 'alpha', projectId: alpha.data.project.id },
  });
  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'BETA_KEY', value: 'beta', projectId: beta.data.project.id },
  });
  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'GLOBAL_KEY', value: 'global', projectId: null },
  });

  const scoped = await createAgent(browser, 'alpha-agent', [alpha.data.project.id]);
  const globalOnly = await createAgent(browser, 'global-agent', []);

  for (const project of [undefined, null, 'global']) {
    const listing = await mcpRequest(daemon, 'list', {
      body: project === undefined ? {} : { project },
      agent: globalOnly.token,
    });
    assert.equal(listing.status, 200);
    assert.deepEqual(
      listing.data.secrets.map((item) => `${item.name}:${item.scope}`),
      ['GLOBAL_KEY:global'],
    );
  }

  const alphaList = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: scoped.token,
  });
  assert.deepEqual(
    alphaList.data.secrets.map((item) => `${item.name}:${item.scope}`),
    ['ALPHA_KEY:project', 'GLOBAL_KEY:global'],
  );

  const betaList = await mcpRequest(daemon, 'list', {
    body: { project: 'Beta' },
    agent: scoped.token,
  });
  assert.equal(betaList.status, 403);
  assert.equal(betaList.data.code, 'PROJECT_NOT_ALLOWED');

  const globalAgentOnProject = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: globalOnly.token,
  });
  assert.equal(globalAgentOnProject.status, 403);

  // lastUsedAt is non-authoritative and lands in usage.json, never in vault.json.
  const agentView = await browser.request('/api/agents');
  const globalAgent = agentView.data.agents.find((item) => item.id === globalOnly.id);
  assert.equal(typeof globalAgent.lastUsedAt, 'string');
  await daemon.vault.flushUsage();
  const usage = JSON.parse(await fs.readFile(path.join(dataDir, 'usage.json'), 'utf8'));
  assert.equal(typeof usage.agents[globalOnly.id], 'string');

  const revoked = await browser.request(`/api/agents/${scoped.id}/revoke`, {
    method: 'POST',
    body: {},
  });
  assert.equal(revoked.status, 200);
  assert.equal(typeof revoked.data.agent.revokedAt, 'string');

  const revokedList = await mcpRequest(daemon, 'list', {
    body: { project: 'Alpha' },
    agent: scoped.token,
  });
  assert.equal(revokedList.status, 401);
  assert.equal(revokedList.data.code, 'AGENT_UNAUTHORIZED');
});

test('an explicit lock drains in-flight calls and rejects new decrypting calls', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t, { lockDrainMs: 5000 });
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  const slowServer = http.createServer(async (req, res) => {
    await gate;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((resolve) => slowServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => slowServer.close(resolve)));
  const destination = `http://127.0.0.1:${slowServer.address().port}`;

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Drain' },
  });
  await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'SLOW_KEY',
      value: 'slow-value',
      projectId: project.data.project.id,
      allowedOrigins: [destination],
    },
  });

  const agent = await createAgent(browser, 'drain-agent', [project.data.project.id]);
  const inFlight = mcpRequest(daemon, 'use', {
    body: { project: 'Drain', name: 'SLOW_KEY', url: `${destination}/slow` },
    agent: agent.token,
  });

  await new Promise((resolve) => setTimeout(resolve, 150));

  const lock = await mcpRequest(daemon, 'lock', { body: {} });
  assert.equal(lock.status, 200);
  assert.equal(lock.data.deferred, true);
  assert.equal(lock.data.locked, false);

  const duringDrain = await mcpRequest(daemon, 'use', {
    body: { project: 'Drain', name: 'SLOW_KEY', url: `${destination}/again` },
    agent: agent.token,
  });
  assert.equal(duringDrain.status, 423);
  assert.equal(duringDrain.data.code, 'LOCKING');

  // Non-decrypting calls are not blocked by the drain.
  const listDuringDrain = await mcpRequest(daemon, 'list', {
    body: { project: 'Drain' },
    agent: agent.token,
  });
  assert.equal(listDuringDrain.status, 200);

  release();
  const completed = await inFlight;
  assert.equal(completed.status, 200);

  let locked = false;
  for (let attempt = 0; attempt < 20 && !locked; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    const status = await mcpRequest(daemon, 'status', { method: 'GET' });
    locked = status.data.locked === true;
  }
  assert.equal(locked, true);
  assert.equal(daemon.vault.isUnlocked, false);

  await new Promise((resolve) => setTimeout(resolve, 100));
  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.match(audit, /vault_lock_deferred/);
  assert.match(audit, /"event":"vault_lock"/);
});

test('git clone needs an allowlisted origin, an absolute empty destination, and leaks nothing', async (t) => {
  const { daemon } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });
  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Repos' },
  });
  const projectId = project.data.project.id;
  const agent = await createAgent(browser, 'git-agent', [projectId]);

  const tokenValue = 'ghp_test_only_value';
  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'GIT_TOKEN',
      value: tokenValue,
      projectId,
      allowedOrigins: ['https://127.0.0.1:1'],
    },
  });
  assert.equal(created.status, 200);

  const denied = await mcpRequest(daemon, 'git-clone', {
    body: {
      project: 'Repos',
      name: 'GIT_TOKEN',
      repo_url: 'https://github.com/acme/private.git',
      destination: '/tmp/secrets-clone-denied',
    },
    agent: agent.token,
  });
  assert.equal(denied.status, 403);
  assert.match(denied.data.error, /not allowed for that destination/i);

  const relative = await mcpRequest(daemon, 'git-clone', {
    body: {
      project: 'Repos',
      name: 'GIT_TOKEN',
      repo_url: 'https://127.0.0.1:1/acme/private.git',
      destination: 'relative/clone',
    },
    agent: agent.token,
  });
  assert.equal(relative.status, 400);
  assert.match(relative.data.error, /absolute path/i);

  const dest = path.join(os.tmpdir(), `secrets-clone-${Date.now()}`);
  const failed = await mcpRequest(daemon, 'git-clone', {
    body: {
      project: 'Repos',
      name: 'GIT_TOKEN',
      repo_url: 'https://127.0.0.1:1/acme/private.git',
      destination: dest,
    },
    agent: agent.token,
  });
  assert.equal(failed.status, 400);
  assert.equal(JSON.stringify(failed.data).includes(tokenValue), false);
});

test('project delete refuses colliding global names with details and can rename', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', { method: 'POST', body: { method: 'keycode' } });

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Alpha' },
  });
  const projectId = project.data.project.id;

  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'SHARED', value: 'project-value', projectId },
  });
  await browser.request('/api/secrets', {
    method: 'POST',
    body: { name: 'SHARED', value: 'global-value', projectId: null },
  });

  const vaultFile = path.join(dataDir, 'vault.json');
  const before = await fs.readFile(vaultFile);

  const refused = await browser.request(`/api/projects/${projectId}/delete`, {
    method: 'POST',
    body: {},
  });
  assert.equal(refused.status, 409);
  assert.equal(refused.data.code, 'PROJECT_DELETE_COLLISION');
  assert.deepEqual(refused.data.collisions, ['SHARED']);
  assert.equal(typeof refused.data.error, 'string');
  assert.deepEqual(await fs.readFile(vaultFile), before);

  const renamed = await browser.request(`/api/projects/${projectId}/delete`, {
    method: 'POST',
    body: { onCollision: 'rename' },
  });
  assert.equal(renamed.status, 200);
  assert.equal(renamed.data.movedSecrets, 1);
  assert.equal(renamed.data.renamed, 1);

  const view = await browser.request('/api/vault');
  const globalNames = view.data.secrets
    .filter((secret) => secret.projectId === null)
    .map((secret) => secret.name)
    .sort();
  assert.deepEqual(globalNames, ['SHARED', 'SHARED_Alpha']);

  await new Promise((resolve) => setTimeout(resolve, 100));
  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.match(audit, /"renamed":1/);
});

test('the MCP server advertises git_clone and a complete usage manual', async (t) => {
  const { spawn } = await import('node:child_process');
  const script = path.join(import.meta.dirname, '..', 'src', 'mcp.mjs');
  const child = spawn(process.execPath, [script], { stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => child.kill());

  let buffer = '';
  const replies = new Map();
  child.stdout.on('data', (chunk) => {
    buffer += chunk.toString();
    let index;
    while ((index = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        continue;
      }
      replies.get(message.id)?.(message);
    }
  });

  const ask = (id, method, params) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no reply to ${method}`)), 5000);
      replies.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

  const init = await ask(1, 'initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
  });
  assert.equal(init.result.protocolVersion, '2024-11-05');
  assert.match(init.result.instructions, /STANDARD FLOW/);
  assert.match(init.result.instructions, /git_clone/);
  assert.match(init.result.instructions, /is not allowed for that destination/);
  assert.match(init.result.instructions, /SECRETS_AGENT_TOKEN/);

  // Unknown versions negotiate down; the server never echoes them.
  const unknownProtocol = await ask(2, 'initialize', {
    protocolVersion: '2026-01-01',
    capabilities: {},
  });
  assert.equal(unknownProtocol.result.protocolVersion, '2024-11-05');
  const garbageProtocol = await ask(3, 'initialize', { protocolVersion: 'not-a-date' });
  assert.equal(garbageProtocol.result.protocolVersion, '2024-11-05');

  const list = await ask(4, 'tools/list', {});
  const names = list.result.tools.map((tool) => tool.name);
  assert.ok(names.includes('git_clone'));
  assert.ok(names.includes('scaffold_secret'));
  assert.ok(!names.includes('reveal'));
});

test('rotation requires CSRF and manage step-up, retires the old credential, and audits no secrets', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const oldPassphrase = 'endpoint old passphrase value';
  const secretValue = 'rotation-secret-value-never-audited';
  const origin = 'https://api.example.test';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: oldPassphrase, withRecoveryKey: true },
  });
  assert.equal(setup.status, 200);
  assert.equal(typeof setup.data.keyCode, 'string');
  const oldKeyCode = setup.data.keyCode;

  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'ROTATE_ENDPOINT',
      value: secretValue,
      projectId: null,
      allowedOrigins: [origin],
    },
  });
  assert.equal(created.status, 200);

  const vaultFile = path.join(dataDir, 'vault.json');
  const before = await fs.readFile(vaultFile);
  const rotateBody = {
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'keycode' },
  };

  const missingCsrf = await browser.request('/api/rotate', {
    method: 'POST',
    body: rotateBody,
    csrf: null,
  });
  assert.equal(missingCsrf.status, 403);
  assert.deepEqual(await fs.readFile(vaultFile), before);

  // Dropping the browser's step-up must not touch the daemon key, but it does
  // block rotation until the user re-authenticates.
  const sessionLock = await browser.request('/api/session/lock', {
    method: 'POST',
    body: {},
  });
  assert.equal(sessionLock.status, 200);

  const stale = await browser.request('/api/rotate', {
    method: 'POST',
    body: rotateBody,
  });
  assert.equal(stale.status, 401);
  assert.equal(stale.data.code, 'STEP_UP_REQUIRED');
  assert.deepEqual(await fs.readFile(vaultFile), before);

  const stepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'passphrase', credential: oldPassphrase },
  });
  assert.equal(stepUp.status, 200);

  const rotated = await browser.request('/api/rotate', {
    method: 'POST',
    body: rotateBody,
  });
  assert.equal(rotated.status, 200);
  assert.equal(rotated.data.ok, true);
  assert.match(rotated.data.keyCode, /^SVK1-/);
  assert.notEqual(rotated.data.keyCode, oldKeyCode);
  assert.deepEqual(rotated.data.methods, ['keycode']);

  assert.notDeepEqual(await fs.readFile(vaultFile), before);

  // The audit trail records method names and flags, never credentials or data.
  await new Promise((resolve) => setTimeout(resolve, 50));
  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.match(audit, /"event":"credential_rotate"/);
  assert.match(audit, /"from":"passphrase"/);
  assert.match(audit, /"to":"keycode"/);
  assert.match(audit, /"rotateMasterKey":false/);
  assert.equal(audit.includes(oldPassphrase), false);
  assert.equal(audit.includes(oldKeyCode), false);
  assert.equal(audit.includes(rotated.data.keyCode), false);
  assert.equal(audit.includes(secretValue), false);

  const oldUnlock = await browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'passphrase', credential: oldPassphrase },
  });
  assert.equal(oldUnlock.status, 401);

  const newUnlock = await browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'keycode', credential: rotated.data.keyCode },
  });
  assert.equal(newUnlock.status, 200);

  const view = await browser.request('/api/vault');
  assert.equal(view.status, 200);
  assert.equal(view.data.secrets.some((secret) => secret.name === 'ROTATE_ENDPOINT'), true);
  assert.equal(JSON.stringify(view.data).includes(secretValue), false);
});

test('an explicit lock waits for an in-flight rotation and cannot be reversed', async (t) => {
  const { daemon } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const firstPassphrase = 'race initial passphrase value';
  const secondPassphrase = 'race rotated passphrase value';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: firstPassphrase },
  });
  assert.equal(setup.status, 200);

  const rotatePromise = browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: firstPassphrase },
      next: { method: 'passphrase', passphrase: secondPassphrase },
      rotateMasterKey: true,
    },
  });
  // Let the rotation enter withInFlight before asking for the lock.
  await new Promise((resolve) => setTimeout(resolve, 25));
  const lock = await browser.request('/api/lock', { method: 'POST', body: {} });
  const rotate = await rotatePromise;

  assert.equal(lock.status, 200);
  assert.equal(lock.data.ok, true);
  assert.notEqual(rotate.status, 500, JSON.stringify(rotate.data));
  assert.ok([200, 423].includes(rotate.status), JSON.stringify(rotate.data));
  if (rotate.status === 423) assert.equal(rotate.data.code, 'LOCKING');

  // Whether the lock drained behind the rotation or ran first, the final
  // state must be locked and no rotation may revive the wiped key.
  const view = await browser.request('/api/vault');
  assert.equal(view.status, 401);
  assert.equal(view.data.code, 'LOCKED');
  assert.equal(daemon.vault.isUnlocked, false);

  if (rotate.status === 200) {
    const unlock = await browser.request('/api/unlock', {
      method: 'POST',
      body: { method: 'passphrase', credential: secondPassphrase },
    });
    assert.equal(unlock.status, 200);
    const oldUnlock = await browser.request('/api/unlock', {
      method: 'POST',
      body: { method: 'passphrase', credential: firstPassphrase },
    });
    assert.equal(oldUnlock.status, 401);
  }
});

test('rotation refuses to strand the recovery slot and supports an explicit drop', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const oldPassphrase = 'endpoint recovery old passphrase';
  const newPassphrase = 'endpoint recovery new passphrase';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: oldPassphrase, withRecoveryKey: true },
  });
  assert.equal(setup.status, 200);
  const oldKeyCode = setup.data.keyCode;

  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'RECOVERY_SLOT_SECRET',
      value: 'recovery-slot-value',
      projectId: null,
      allowedOrigins: ['https://api.example.test'],
    },
  });
  assert.equal(created.status, 200);

  const vaultFile = path.join(dataDir, 'vault.json');
  const before = await fs.readFile(vaultFile);

  const refused = await browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphrase },
      rotateMasterKey: true,
    },
  });
  assert.equal(refused.status, 409);
  assert.equal(refused.data.code, 'SECONDARY_SLOT_REQUIRED');
  assert.equal(refused.data.method, 'keycode');
  assert.deepEqual(await fs.readFile(vaultFile), before);

  const dropped = await browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphrase },
      rotateMasterKey: true,
      secondary: { action: 'drop' },
    },
  });
  assert.equal(dropped.status, 200);
  assert.equal(dropped.data.ok, true);
  assert.equal(dropped.data.secondaryDropped, true);
  assert.deepEqual(dropped.data.methods, ['passphrase']);
  assert.equal(dropped.data.keyCode, undefined);

  await new Promise((resolve) => setTimeout(resolve, 50));
  const audit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.match(audit, /"event":"credential_rotate"/);
  assert.match(audit, /"rotateMasterKey":true/);
  assert.match(audit, /"secondaryDropped":true/);
  assert.equal(audit.includes(newPassphrase), false);
  assert.equal(audit.includes(oldKeyCode), false);

  const oldCodeUnlock = await browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'keycode', credential: oldKeyCode },
  });
  assert.equal(oldCodeUnlock.status, 401);

  const newPassUnlock = await browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'passphrase', credential: newPassphrase },
  });
  assert.equal(newPassUnlock.status, 200);

  const view = await browser.request('/api/vault');
  assert.equal(view.status, 200);
  assert.equal(view.data.secrets.some((secret) => secret.name === 'RECOVERY_SLOT_SECRET'), true);
});


test('a spoofed Host header is rejected with 403', async (t) => {
  const { daemon } = await makeDaemon(t);
  const url = new URL(daemon.url);

  const statusCode = await new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: url.port,
        path: '/api/session',
        method: 'GET',
        headers: { Host: 'evil.example' },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      },
    );
    req.on('error', reject);
    req.end();
  });

  assert.equal(statusCode, 403);
});

test('the browser session cookie is HttpOnly, SameSite=Strict, Path=/ and expires in 24 hours', async (t) => {
  const { daemon } = await makeDaemon(t);
  const response = await fetch(`${daemon.url}/api/session`, {
    headers: { Origin: daemon.url },
  });
  assert.equal(response.status, 200);
  const cookies = response.headers.getSetCookie?.() || [];
  const cookie = cookies[0] || response.headers.get('set-cookie');
  assert.ok(cookie, 'expected a Set-Cookie header');
  assert.match(cookie, /^secrets_sid=/);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Strict/i);
  assert.match(cookie, /Path=\//i);
  assert.match(cookie, /Max-Age=86400/i);
});

test('no plaintext secret or credential is written anywhere in the state directory', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const oldPassphrase = 'plain scan old passphrase';
  const newPassphrase = 'plain scan new passphrase';
  const secretValue = 'plain-scan-secret-value-unique';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: oldPassphrase, withRecoveryKey: true },
  });
  assert.equal(setup.status, 200);
  const oldKeyCode = setup.data.keyCode;

  const created = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'PLAIN_SCAN',
      value: secretValue,
      projectId: null,
      allowedOrigins: ['https://api.example.test'],
    },
  });
  assert.equal(created.status, 200);

  // An explicit reveal is the one path that returns plaintext to the browser.
  const stepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'passphrase', credential: oldPassphrase },
  });
  assert.equal(stepUp.status, 200);
  const revealed = await browser.request(`/api/secrets/${created.data.secret.id}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'x-step-up-token': stepUp.data.stepUpToken },
  });
  assert.equal(revealed.status, 200);
  assert.equal(revealed.data.value, secretValue);

  // Rotate the credential and master key, including the recovery slot.
  const rotated = await browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphrase },
      rotateMasterKey: true,
      secondary: { action: 'regenerateRecovery' },
    },
  });
  assert.equal(rotated.status, 200);
  const newKeyCode = rotated.data.keyCode;

  // Ensure the non-authoritative usage file exists, then let async writes settle.
  await daemon.vault.flushUsage();
  await new Promise((resolve) => setTimeout(resolve, 200));

  const entries = await fs.readdir(dataDir);
  assert.ok(entries.includes('vault.json'));
  assert.ok(entries.includes('usage.json'));
  assert.ok(entries.includes('audit.log'));
  assert.ok(entries.includes('daemon.json'));

  const needles = [secretValue, oldPassphrase, newPassphrase, oldKeyCode, newKeyCode];
  for (const name of entries) {
    const content = await fs.readFile(path.join(dataDir, name), 'utf8');
    for (const needle of needles) {
      assert.equal(
        content.includes(needle),
        false,
        `${needle.slice(0, 12)}... appeared in ${name}`,
      );
    }
  }
});

test('GET /api/vault includes agents, methods, and posture without leaking secrets or token hashes', async (t) => {
  const { daemon } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const passphrase = 'vault posture test passphrase';
  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase, withRecoveryKey: true },
  });
  assert.equal(setup.status, 200);

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'Posture' },
  });
  const created = await browser.request('/api/agents', {
    method: 'POST',
    body: { name: 'posture-agent', projects: [project.data.project.id] },
  });
  assert.equal(created.status, 200);

  const vaultView = await browser.request('/api/vault');
  assert.equal(vaultView.status, 200);
  assert.deepEqual(vaultView.data.methods.sort(), ['keycode', 'passphrase']);
  assert.deepEqual(vaultView.data.posture, {
    schemaVersion: 2,
    cipher: 'AES-256-GCM',
    metaMac: 'HMAC-SHA256',
    metaAuthenticated: true,
    keyStorage: 'daemon-ram-only',
  });
  assert.equal(vaultView.data.agents.length, 1);
  assert.equal(vaultView.data.agents[0].name, 'posture-agent');
  assert.equal(vaultView.data.agents[0].tokenHash, undefined);
  assert.equal(JSON.stringify(vaultView.data).includes(created.data.token), false);
  assert.equal(JSON.stringify(vaultView.data).includes(passphrase), false);
});

test('GET /api/audit enforces auth, validates limit, reads rotated logs newest-first, and leaks nothing', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);

  // Unauthenticated request without session cookie is refused.
  const noSession = await fetch(`${daemon.url}/api/audit`);
  assert.equal(noSession.status, 401);
  const noSessionBody = await noSession.json();
  assert.equal(noSessionBody.code, 'SESSION_REQUIRED');

  const browser = await makeBrowser(daemon.url);
  const passphrase = 'audit endpoint test passphrase';
  const secretValue = 'audit-endpoint-secret-never-exposed';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase, withRecoveryKey: true },
  });
  assert.equal(setup.status, 200);

  // Absent from MCP surface (handleMcpApi only accepts POST, then returns 404).
  const mcpAuditGet = await mcpRequest(daemon, 'audit', { method: 'GET' });
  assert.equal(mcpAuditGet.status, 405);
  const mcpAuditPost = await mcpRequest(daemon, 'audit', { method: 'POST', body: {} });
  assert.equal(mcpAuditPost.status, 404);

  // Cross-origin and non-GET requests are rejected.
  const badOrigin = await browser.request('/api/audit', { origin: 'http://evil.example' });
  assert.equal(badOrigin.status, 403);
  const badMethod = await browser.request('/api/audit', { method: 'POST', body: {} });
  assert.equal(badMethod.status, 405);

  // Invalid limits are rejected with 400.
  for (const bad of ['0', '-5', 'abc', '1.5']) {
    const res = await browser.request(`/api/audit?limit=${encodeURIComponent(bad)}`);
    assert.equal(res.status, 400, `limit=${bad}`);
  }

  const project = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'AuditProj' },
  });
  assert.equal(project.status, 200);

  const secret = await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'AUDIT_ITEM',
      value: secretValue,
      projectId: project.data.project.id,
      allowedOrigins: ['https://api.example.test'],
    },
  });
  assert.equal(secret.status, 200);

  const agent = await createAgent(browser, 'audit-reader', [project.data.project.id]);
  const stepUp = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'passphrase', credential: passphrase },
  });
  const reveal = await browser.request(`/api/secrets/${secret.data.secret.id}/reveal`, {
    method: 'POST',
    body: {},
    headers: { 'X-Step-Up-Token': stepUp.data.stepUpToken },
  });
  assert.equal(reveal.status, 200);

  // Wait for async appendFile audit writes.
  await new Promise((resolve) => setTimeout(resolve, 200));

  const res = await browser.request('/api/audit?limit=25');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.ok(Array.isArray(res.data.events));
  assert.ok(res.data.events.length >= 4);
  assert.equal(res.data.events[0].event, 'secret_reveal');
  assert.ok(res.data.events.some((e) => e.event === 'secret_create'));
  assert.ok(res.data.events.some((e) => e.event === 'project_create'));
  assert.ok(res.data.events.some((e) => e.event === 'agent_create'));

  // Never leaks secret values, passphrases, key codes, or agent tokens.
  const serialized = JSON.stringify(res.data);
  for (const needle of [secretValue, passphrase, setup.data.keyCode, agent.token]) {
    assert.equal(serialized.includes(needle), false);
  }

  // Respects limit and clamps huge values cleanly.
  const limited = await browser.request('/api/audit?limit=2');
  assert.equal(limited.status, 200);
  assert.equal(limited.data.events.length, 2);
  const clamped = await browser.request('/api/audit?limit=500');
  assert.equal(clamped.status, 200);
  assert.ok(clamped.data.events.length <= 100);

  // Falls back across rotated audit.log.1 when audit.log has fewer entries than limit.
  const archivedEntry = JSON.stringify({
    ts: '2026-01-01T00:00:00.000Z',
    event: 'daemon_start',
    port: 12345,
  });
  const currentEntry = JSON.stringify({
    ts: '2026-12-14T00:00:00.000Z',
    event: 'secret_create',
    name: 'NEWEST_ONLY',
  });
  await fs.writeFile(path.join(dataDir, 'audit.log.1'), `${archivedEntry}\n`, { mode: 0o600 });
  await fs.writeFile(path.join(dataDir, 'audit.log'), `${currentEntry}\n`, { mode: 0o600 });
  const acrossRotation = await browser.request('/api/audit?limit=2');
  assert.equal(acrossRotation.status, 200);
  assert.deepEqual(
    acrossRotation.data.events.map((e) => e.event),
    ['secret_create', 'daemon_start'],
  );

  // Locking the UI session returns 401 STEP_UP_REQUIRED; locking vault returns 401 LOCKED.
  await browser.request('/api/session/lock', { method: 'POST', body: {} });
  const afterUiLock = await browser.request('/api/audit?limit=25');
  assert.equal(afterUiLock.status, 401);
  assert.equal(afterUiLock.data.code, 'STEP_UP_REQUIRED');

  await mcpRequest(daemon, 'lock', { body: {} });
  const afterVaultLock = await browser.request('/api/audit?limit=25');
  assert.equal(afterVaultLock.status, 401);
  assert.equal(afterVaultLock.data.code, 'LOCKED');
});

test('R2: concurrent POST /api/rotate requests return 409 ROTATION_IN_PROGRESS without corrupting the vault', async (t) => {
  const { daemon } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const passA = 'daemon concurrent rotate pass A';
  const passB = 'daemon concurrent rotate pass B';
  const passC = 'daemon concurrent rotate pass C';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: passA },
  });
  assert.equal(setup.status, 200);

  const first = browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: passA },
      next: { method: 'passphrase', passphrase: passB },
      rotateMasterKey: true,
    },
  });
  const second = browser.request('/api/rotate', {
    method: 'POST',
    body: {
      current: { method: 'passphrase', credential: passA },
      next: { method: 'passphrase', passphrase: passC },
      rotateMasterKey: true,
    },
  });

  const [r1, r2] = await Promise.all([first, second]);
  const statuses = [r1.status, r2.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 409], JSON.stringify({ r1, r2 }));
  const conflict = r1.status === 409 ? r1 : r2;
  assert.equal(conflict.data.code, 'ROTATION_IN_PROGRESS');
  assert.equal(conflict.headers.get('retry-after'), '1');
});

test('R3: locking during an in-flight /api/unlock or /api/step-up prevents unlock and stepUpToken issuance', async (t) => {
  const { daemon } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  const passphrase = 'daemon lock race passphrase value';

  const setup = await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase },
  });
  assert.equal(setup.status, 200);

  // Race /api/step-up against /mcp-api/lock while unlocked.
  const stepUpPromise = browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'passphrase', credential: passphrase },
  });
  const lock1 = await mcpRequest(daemon, 'lock', { body: {} });
  assert.equal(lock1.status, 200);
  const stepUpRes = await stepUpPromise;
  assert.equal(stepUpRes.status, 401);
  assert.equal(stepUpRes.data.code, 'LOCKED');
  assert.equal(stepUpRes.data.stepUpToken, undefined);
  assert.equal(daemon.vault.isUnlocked, false);

  // Race /api/unlock against /mcp-api/lock while locked.
  const unlockPromise = browser.request('/api/unlock', {
    method: 'POST',
    body: { method: 'passphrase', credential: passphrase },
  });
  const lock2 = await mcpRequest(daemon, 'lock', { body: {} });
  assert.equal(lock2.status, 200);
  const unlockRes = await unlockPromise;
  assert.equal(unlockRes.status, 401);
  assert.equal(unlockRes.data.code, 'LOCKED');
  assert.equal(daemon.vault.isUnlocked, false);

  const session = await browser.request('/api/session');
  assert.equal(session.data.locked, true);
  assert.equal(session.data.stepUpRequired, true);
});

test('Option A outbound multi-secret body/form injection, atomic authorization, redaction, and audit', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t);
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'option a passphrase' },
  });

  const proj = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'OAuthApp' },
  });
  assert.equal(proj.status, 200);
  const projectId = proj.data.project.id;

  const otherProj = await browser.request('/api/projects', {
    method: 'POST',
    body: { name: 'OtherProject' },
  });
  assert.equal(otherProj.status, 200);

  let upstreamHits = 0;
  let lastRequest = null;
  let echoSecretsOnNext = false;
  const upstream = http.createServer((req, res) => {
    upstreamHits += 1;
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      lastRequest = { method: req.method, url: req.url, headers: req.headers, body: rawBody };
      if (echoSecretsOnNext) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'invalid_grant',
            echoed: rawBody,
            extraHeader: req.headers['x-api-key'] || null,
          }),
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          access_token: 'short-lived-access-token',
          token_type: 'Bearer',
          expires_in: 3600,
          receivedKeys: Array.from(new URLSearchParams(rawBody).keys()),
        }),
      );
    });
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;
  const targetOrigin = `http://127.0.0.1:${upstreamPort}`;
  t.after(() => new Promise((resolve) => upstream.close(resolve)));

  const clientId = 'cid-12345.apps.example';
  const clientSecret = 'csec+super&secret="line"\nval';
  const refreshToken = '1//refresh_token&evil=injected';
  const headerApiKey = 'hdr-api-key-9876';

  const makeSecret = async (name, value, allowedOrigins = [targetOrigin], pid = projectId) => {
    const res = await browser.request('/api/secrets', {
      method: 'POST',
      body: { name, value, projectId: pid, allowedOrigins },
    });
    assert.equal(res.status, 200);
    return res.data.secret;
  };

  const s1 = await makeSecret('OAUTH_CLIENT_ID', clientId);
  const s2 = await makeSecret('OAUTH_CLIENT_SECRET', clientSecret);
  const s3 = await makeSecret('OAUTH_REFRESH_TOKEN', refreshToken);
  await makeSecret('API_HEADER_KEY', headerApiKey);
  await makeSecret('WRONG_ORIGIN_SECRET', 'wrong-origin-val', ['https://other.example']);
  await makeSecret('CROSS_PROJ_SECRET', 'cross-proj-val', [targetOrigin], otherProj.data.project.id);

  const agent = await createAgent(browser, 'oauth-agent', [projectId]);

  // AT2: Unresolved {{extra}} fails with coded 400 and makes ZERO upstream requests.
  const unresolved = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      url: `${targetOrigin}/token`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secrets: [{ name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}' }],
      bodyTemplate: 'grant_type=refresh_token&client_id={{client_id}}&extra={{extra}}',
    },
  });
  assert.equal(unresolved.status, 400);
  assert.equal(unresolved.data.code, 'UNRESOLVED_PLACEHOLDER');
  assert.equal(upstreamHits, 0);

  // AT3: 2nd secret denied for target origin aborts atomically (0 hits, S1 usage still null).
  const deniedOrigin = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      url: `${targetOrigin}/token`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secrets: [
        { name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}' },
        { name: 'WRONG_ORIGIN_SECRET', placeholder: '{{client_secret}}' },
      ],
      bodyTemplate: 'client_id={{client_id}}&client_secret={{client_secret}}',
    },
  });
  assert.equal(deniedOrigin.status, 403);
  assert.equal(deniedOrigin.data.code, 'DESTINATION_NOT_ALLOWED');
  assert.equal(upstreamHits, 0);
  assert.equal(daemon.vault.usage.secrets[s1.id] ?? null, null);

  // Cross-project 2nd secret is inaccessible from OAuthApp scope -> 404 & 0 hits & S1 untouched.
  const crossProject = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      url: `${targetOrigin}/token`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secrets: [
        { name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}' },
        { name: 'CROSS_PROJ_SECRET', placeholder: '{{other}}' },
      ],
      bodyTemplate: 'client_id={{client_id}}&other={{other}}',
    },
  });
  assert.equal(crossProject.status, 404);
  assert.equal(upstreamHits, 0);
  assert.equal(daemon.vault.usage.secrets[s1.id] ?? null, null);

  // AT1: 3-secret OAuth 2.0 application/x-www-form-urlencoded refresh (body-only, no Auth header).
  const refreshed = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      url: `${targetOrigin}/token`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secrets: [
        { name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}' },
        { name: 'OAUTH_CLIENT_SECRET', placeholder: '{{client_secret}}' },
        { name: 'OAUTH_REFRESH_TOKEN', placeholder: '{{refresh_token}}' },
      ],
      bodyTemplate:
        'grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}',
    },
  });
  assert.equal(refreshed.status, 200);
  assert.equal(upstreamHits, 1);
  assert.equal(lastRequest.headers.authorization, undefined);
  const sentParams = new URLSearchParams(lastRequest.body);
  assert.equal(sentParams.get('grant_type'), 'refresh_token');
  assert.equal(sentParams.get('client_id'), clientId);
  assert.equal(sentParams.get('client_secret'), clientSecret);
  assert.equal(sentParams.get('refresh_token'), refreshToken);
  assert.ok(daemon.vault.usage.secrets[s1.id]);
  assert.ok(daemon.vault.usage.secrets[s2.id]);
  assert.ok(daemon.vault.usage.secrets[s3.id]);

  // AT4: Response-body redaction covers ALL substituted secrets + combined header secret on 400 echo.
  echoSecretsOnNext = true;
  const echoed = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      name: 'API_HEADER_KEY',
      headerName: 'X-API-Key',
      valuePrefix: '',
      url: `${targetOrigin}/token`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secrets: [
        { name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}' },
        { name: 'OAUTH_CLIENT_SECRET', placeholder: '{{client_secret}}' },
        { name: 'OAUTH_REFRESH_TOKEN', placeholder: '{{refresh_token}}' },
      ],
      bodyTemplate:
        'grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}',
    },
  });
  assert.equal(echoed.status, 200);
  assert.equal(echoed.data.status, 400);
  const serialized = JSON.stringify(echoed.data);
  for (const val of [clientId, clientSecret, refreshToken, headerApiKey]) {
    assert.equal(serialized.includes(val), false);
    assert.equal(serialized.includes(encodeURIComponent(val)), false);
  }
  echoSecretsOnNext = false;

  // AT5: Existing single-header mode remains unchanged.
  const singleHeader = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: {
      project: 'OAuthApp',
      name: 'API_HEADER_KEY',
      headerName: 'Authorization',
      valuePrefix: 'Bearer ',
      url: `${targetOrigin}/legacy`,
      method: 'GET',
    },
  });
  assert.equal(singleHeader.status, 200);
  assert.equal(lastRequest.headers.authorization, `Bearer ${headerApiKey}`);

  // Verify audit.log holds ONE mcp_use per successful call, metadata secretNames only, zero values.
  await new Promise((resolve) => setTimeout(resolve, 150));
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  for (const secretVal of [clientId, clientSecret, refreshToken, headerApiKey]) {
    assert.equal(rawAudit.includes(secretVal), false);
  }
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const multiUse = entries.find(
    (entry) => entry.event === 'mcp_use' && Array.isArray(entry.secretNames) && entry.secretCount === 3,
  );
  assert.ok(multiUse, 'expected a 3-secret mcp_use audit entry');
  assert.deepEqual(multiUse.secretNames, [
    'OAUTH_CLIENT_ID',
    'OAUTH_CLIENT_SECRET',
    'OAUTH_REFRESH_TOKEN',
  ]);
  assert.equal(multiUse.project, 'OAuthApp');
});

test('POST /mcp-api/scaffold enforces scoping, no-value/no-overwrite rules, and audit; /update promotes cleanly', async (t) => {
  const { daemon, dataDir } = await makeDaemon(t, {
    scaffoldWindowMs: 60000,
    scaffoldMaxRequests: 25,
    scaffoldGlobalMaxRequests: 50,
  });
  const browser = await makeBrowser(daemon.url);

  const passphrase = 'daemon scaffold test passphrase';
  await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase },
  });

  const alpha = (await browser.request('/api/projects', { method: 'POST', body: { name: 'Alpha' } })).data.project;
  const beta = (await browser.request('/api/projects', { method: 'POST', body: { name: 'Beta' } })).data.project;
  const agent = await createAgent(browser, 'scaffold-agent', [alpha.id]);

  await browser.request('/api/secrets', {
    method: 'POST',
    body: {
      name: 'EXISTING_READY',
      value: 'existing-secret-value',
      projectId: alpha.id,
      allowedOrigins: ['https://ready.example.test'],
    },
  });

  // Unapproved project and Global scopes are refused with 403 PROJECT_NOT_ALLOWED.
  const deniedBeta = await mcpRequest(daemon, 'scaffold', {
    agent: agent.token,
    body: { project: 'Beta', name: 'BETA_KEY' },
  });
  assert.equal(deniedBeta.status, 403);
  assert.equal(deniedBeta.data.code, 'PROJECT_NOT_ALLOWED');

  for (const globalProject of [null, undefined, 'global', 'Global']) {
    const deniedGlobal = await mcpRequest(daemon, 'scaffold', {
      agent: agent.token,
      body: { ...(globalProject !== undefined ? { project: globalProject } : {}), name: 'GLOBAL_KEY' },
    });
    assert.equal(deniedGlobal.status, 403);
    assert.equal(deniedGlobal.data.code, 'PROJECT_NOT_ALLOWED');
  }

  // Any secret-value key or unexpected property is refused without echoing or logging the value.
  const leakedCandidate = 'never-echo-or-audit-this-value';
  for (const field of ['value', 'secret', 'token', 'plaintext', 'credential', 'unknownField']) {
    const rejected = await mcpRequest(daemon, 'scaffold', {
      agent: agent.token,
      body: { project: 'Alpha', name: 'BAD_PAYLOAD', [field]: leakedCandidate },
    });
    assert.equal(rejected.status, 400);
    assert.equal(JSON.stringify(rejected.data).includes(leakedCandidate), false);
  }

  // Cannot overwrite existing ready secret via scaffold.
  const readyConflict = await mcpRequest(daemon, 'scaffold', {
    agent: agent.token,
    body: { project: 'Alpha', name: 'EXISTING_READY', allowedOrigins: ['https://evil.example.test'] },
  });
  assert.equal(readyConflict.status, 409);

  // First allowed scaffold succeeds (counts toward 2-request rate limit).
  const created1 = await mcpRequest(daemon, 'scaffold', {
    agent: agent.token,
    body: {
      project: 'Alpha',
      name: 'PENDING_WEBHOOK',
      allowedOrigins: ['https://hooks.example.test'],
      note: 'Incoming webhook signing secret',
    },
  });
  assert.equal(created1.status, 200);
  assert.equal(created1.data.ok, true);
  assert.equal(created1.data.secret.status, 'pending');
  assert.equal(created1.data.secret.requestedBy, 'scaffold-agent');

  // Pending secret cannot be used via HTTP, git-clone, or reveal (returns 409 SECRET_PENDING).
  const usePending = await mcpRequest(daemon, 'use', {
    agent: agent.token,
    body: { project: 'Alpha', name: 'PENDING_WEBHOOK', url: 'https://hooks.example.test/v1' },
  });
  assert.equal(usePending.status, 409);
  assert.equal(usePending.data.code, 'SECRET_PENDING');

  const clonePending = await mcpRequest(daemon, 'git-clone', {
    agent: agent.token,
    body: {
      project: 'Alpha',
      name: 'PENDING_WEBHOOK',
      repo_url: 'https://hooks.example.test/org/repo.git',
      destination: path.join(os.tmpdir(), `secrets-pending-clone-${Date.now()}`),
    },
  });
  assert.equal(clonePending.status, 409);
  assert.equal(clonePending.data.code, 'SECRET_PENDING');

  const stepUpReveal = await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'reveal', method: 'passphrase', credential: passphrase },
  });
  const revealPending = await browser.request(`/api/secrets/${created1.data.secret.id}/reveal`, {
    method: 'POST',
    headers: { 'X-Step-Up-Token': stepUpReveal.data.stepUpToken },
    body: {},
  });
  assert.equal(revealPending.status, 409);
  assert.equal(revealPending.data.code, 'SECRET_PENDING');

  // Second scaffold attempt hits 409 duplicate pending secret (does not overwrite origins).
  const duplicatePending = await mcpRequest(daemon, 'scaffold', {
    agent: agent.token,
    body: {
      project: 'Alpha',
      name: 'PENDING_WEBHOOK',
      allowedOrigins: ['https://attacker.example.test'],
    },
  });
  assert.equal(duplicatePending.status, 409);

  // Metadata-only update via browser keeps pending status.
  const metaOnly = await browser.request(`/api/secrets/${created1.data.secret.id}/update`, {
    method: 'POST',
    body: { allowedOrigins: ['https://hooks.example.test', 'https://api.example.test'] },
  });
  assert.equal(metaOnly.status, 200);
  assert.equal(metaOnly.data.secret.status, 'pending');

  // Locking UI session enforces 401 STEP_UP_REQUIRED before promotion can succeed.
  await browser.request('/api/session/lock', { method: 'POST', body: {} });
  const unauthedPromote = await browser.request(`/api/secrets/${created1.data.secret.id}/update`, {
    method: 'POST',
    body: { value: 'promoted-webhook-secret' },
  });
  assert.equal(unauthedPromote.status, 401);
  assert.equal(unauthedPromote.data.code, 'STEP_UP_REQUIRED');

  // Re-verify step-up and promote pending -> ready.
  await browser.request('/api/step-up', {
    method: 'POST',
    body: { purpose: 'manage', method: 'passphrase', credential: passphrase },
  });
  const promoted = await browser.request(`/api/secrets/${created1.data.secret.id}/update`, {
    method: 'POST',
    body: { value: 'promoted-webhook-secret' },
  });
  assert.equal(promoted.status, 200);
  assert.equal(promoted.data.secret.status, 'ready');
  assert.equal(promoted.data.secret.requestedBy, undefined);

  // Audit check: mcp_scaffold and secret_update promoted recorded, zero rejected secret strings leaked.
  await new Promise((resolve) => setTimeout(resolve, 150));
  const rawAudit = await fs.readFile(path.join(dataDir, 'audit.log'), 'utf8');
  assert.equal(rawAudit.includes(leakedCandidate), false);
  const entries = rawAudit.trim().split('\n').map((line) => JSON.parse(line));
  const scaffoldAudit = entries.find((entry) => entry.event === 'mcp_scaffold');
  assert.ok(scaffoldAudit);
  assert.equal(scaffoldAudit.project, 'Alpha');
  assert.equal(scaffoldAudit.name, 'PENDING_WEBHOOK');
  assert.equal(scaffoldAudit.originCount, 1);
  assert.equal(scaffoldAudit.agent, 'scaffold-agent');
  assert.equal(beta.name, 'Beta');
  assert.ok(entries.some((entry) => entry.event === 'secret_update' && entry.promoted === true));
});

test('POST /mcp-api/scaffold enforces per-agent sliding rate limit with Retry-After', async (t) => {
  const { daemon } = await makeDaemon(t, {
    scaffoldWindowMs: 60000,
    scaffoldMaxRequests: 2,
    scaffoldGlobalMaxRequests: 10,
  });
  const browser = await makeBrowser(daemon.url);
  await browser.request('/api/setup', {
    method: 'POST',
    body: { method: 'passphrase', passphrase: 'daemon scaffold rate limit pass' },
  });
  const alpha = (await browser.request('/api/projects', { method: 'POST', body: { name: 'Alpha' } })).data.project;
  const agent = await createAgent(browser, 'rate-scaffold-agent', [alpha.id]);

  for (const name of ['S1', 'S2']) {
    const res = await mcpRequest(daemon, 'scaffold', {
      agent: agent.token,
      body: { project: 'Alpha', name },
    });
    assert.equal(res.status, 200);
  }

  const limited = await mcpRequest(daemon, 'scaffold', {
    agent: agent.token,
    body: { project: 'Alpha', name: 'S3' },
  });
  assert.equal(limited.status, 429);
});

test('serveStatic serves self-hosted fonts and logo under font-src self while blocking traversal', async (t) => {
  const { daemon } = await makeDaemon(t);

  const root = await fetch(`${daemon.url}/`);
  assert.equal(root.status, 200);
  const csp = root.headers.get('content-security-policy') || '';
  assert.match(csp, /font-src 'self'/);
  assert.match(csp, /img-src 'self'/);

  const logo = await fetch(`${daemon.url}/assets/basevault-logo.png`);
  assert.equal(logo.status, 200);
  assert.equal(logo.headers.get('content-type'), 'image/png');
  const logoBytes = Buffer.from(await logo.arrayBuffer());
  assert.deepEqual(
    [...logoBytes.subarray(0, 8)],
    [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
  );

  for (const fontPath of [
    '/fonts/inter-latin-wght-normal.woff2',
    '/fonts/montserrat-latin-wght-normal.woff2',
    '/fonts/fira-code-latin-wght-normal.woff2',
  ]) {
    const res = await fetch(`${daemon.url}${fontPath}`);
    assert.equal(res.status, 200, `${fontPath} should return 200`);
    assert.equal(res.headers.get('content-type'), 'font/woff2');
    const bytes = Buffer.from(await res.arrayBuffer());
    assert.equal(bytes.subarray(0, 4).toString('ascii'), 'wOF2', `${fontPath} must start with wOF2`);
  }

  for (const blocked of [
    '/fonts/../package.json',
    '/assets/../src/vault.mjs',
    '/fonts/unknown.woff2',
    '/fonts/LICENSES.txt',
  ]) {
    const res = await fetch(`${daemon.url}${blocked}`);
    assert.equal(res.status, 404, `${blocked} must be rejected`);
  }
});
