import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { ORIGIN_PRESETS } from '../public/lib.js';
import { performSecretRequest, prepareSecretRequestSpec } from '../src/outbound.mjs';
import { Vault } from '../src/vault.mjs';
import { HF_WHOAMI_URL, summarizeWhoami } from '../src/verify-hf-token.mjs';

const HF_CORE_ORIGINS = [
  'https://huggingface.co',
  'https://router.huggingface.co',
  'https://api.endpoints.huggingface.cloud',
  'https://datasets-server.huggingface.co',
];
const FAKE_HF_TOKEN = 'hf_test_placeholder_value';

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

async function makeVault(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-hf-test-'));
  const file = path.join(dir, 'vault.json');
  const created = await Vault.create(file, { keyCode: true });
  t.after(async () => {
    await created.vault.flushUsage();
    await fs.rm(dir, { recursive: true, force: true });
  });
  return { ...created, dir, file };
}

test('Hugging Face origin presets list the 4 core origins, no wildcards, and no legacy api-inference host', () => {
  const group = ORIGIN_PRESETS.find((entry) => entry.provider === 'Hugging Face');
  assert.ok(group, 'expected a Hugging Face origin preset group');
  assert.deepEqual(
    group.items.map(([origin]) => origin),
    HF_CORE_ORIGINS,
  );

  for (const preset of ORIGIN_PRESETS) {
    for (const [origin] of preset.items) {
      assert.equal(new URL(origin).origin, origin, `${origin} must be an exact origin`);
      assert.equal(origin.includes('*'), false, `${origin} must not contain a wildcard`);
      assert.notEqual(origin, 'https://api-inference.huggingface.co');
    }
  }
  assert.equal(
    ORIGIN_PRESETS.some((entry) =>
      entry.items.some(([origin]) => /\.hf\.space$|\.hf\.jobs$/.test(origin)),
    ),
    false,
    'per-Space and per-Job origins are added on demand, not as wildcards',
  );
});

test('global HF_TOKEN validates with all 4 core origins and is blocked for unlisted and legacy origins', async (t) => {
  const { vault } = await makeVault(t);
  await vault.createProject('Alpha');
  const secret = await vault.createSecret({
    name: 'HF_TOKEN',
    value: FAKE_HF_TOKEN,
    projectId: null,
    allowedOrigins: HF_CORE_ORIGINS,
  });

  assert.equal(secret.projectId, null);
  assert.deepEqual(secret.allowedOrigins, HF_CORE_ORIGINS);
  assert.deepEqual(vault.listForAgent(null).secrets, [{ name: 'HF_TOKEN', scope: 'global' }]);
  assert.deepEqual(vault.listForAgent('Alpha').secrets, [{ name: 'HF_TOKEN', scope: 'global' }]);

  for (const origin of HF_CORE_ORIGINS) {
    assert.equal(vault.resolveForUse(null, 'HF_TOKEN', origin).value, FAKE_HF_TOKEN);
    assert.equal(vault.resolveForUse('Alpha', 'HF_TOKEN', origin).scope, 'global');
    assert.equal(
      vault.resolveManyForUse('Alpha', ['HF_TOKEN'], origin).values.get('HF_TOKEN'),
      FAKE_HF_TOKEN,
    );
  }

  for (const denied of ['https://example.com', 'https://api-inference.huggingface.co']) {
    assert.throws(
      () => vault.resolveForUse(null, 'HF_TOKEN', denied),
      (error) => error.code === 'DESTINATION_NOT_ALLOWED',
      denied,
    );
    assert.throws(
      () => vault.resolveManyForUse(null, ['HF_TOKEN'], denied),
      (error) => error.code === 'DESTINATION_NOT_ALLOWED',
      denied,
    );
  }

  assert.equal(JSON.stringify(vault.listForAgent(null)).includes(FAKE_HF_TOKEN), false);
});

test('Space and Job origins match only the exact host that was added on demand', async (t) => {
  const { vault } = await makeVault(t);
  const spaceOrigin = 'https://my-demo.hf.space';
  const jobOrigin = 'https://my-job--7860.hf.jobs';
  await vault.createSecret({
    name: 'HF_TOKEN',
    value: FAKE_HF_TOKEN,
    projectId: null,
    allowedOrigins: [...HF_CORE_ORIGINS, spaceOrigin, jobOrigin],
  });

  assert.equal(vault.resolveForUse(null, 'HF_TOKEN', spaceOrigin).value, FAKE_HF_TOKEN);
  assert.equal(vault.resolveForUse(null, 'HF_TOKEN', jobOrigin).value, FAKE_HF_TOKEN);

  for (const denied of [
    'https://other.hf.space',
    'https://other-job--7860.hf.jobs',
    'https://*.hf.space',
    'https://*.hf.jobs',
    'https://example.com',
  ]) {
    assert.throws(
      () => vault.resolveForUse(null, 'HF_TOKEN', denied),
      (error) => error.code === 'DESTINATION_NOT_ALLOWED',
      denied,
    );
  }
});

test('X-HF-Authorization header injection works for Space calls without an Authorization header', async (t) => {
  let seenHeaders = null;
  const server = http.createServer((req, res) => {
    seenHeaders = req.headers;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, echoed: req.headers['x-hf-authorization'] }));
  });
  const port = await listen(server);
  t.after(() => close(server));

  const spec = prepareSecretRequestSpec({
    name: 'HF_TOKEN',
    headerName: 'X-HF-Authorization',
    valuePrefix: 'Bearer ',
    url: `http://127.0.0.1:${port}/`,
    method: 'GET',
  });
  assert.equal(spec.hasHeaderSecret, true);
  assert.equal(spec.headerSecretName, 'HF_TOKEN');

  const result = await performSecretRequest({
    url: `http://127.0.0.1:${port}/`,
    method: 'GET',
    secretHeaderName: 'X-HF-Authorization',
    secretValue: FAKE_HF_TOKEN,
    valuePrefix: 'Bearer ',
  });

  assert.equal(result.status, 200);
  assert.equal(seenHeaders['x-hf-authorization'], `Bearer ${FAKE_HF_TOKEN}`);
  assert.equal(seenHeaders.authorization, undefined);
  assert.equal(JSON.stringify(result).includes(FAKE_HF_TOKEN), false);
  assert.match(result.body, /\[REDACTED\]/);
});

test('HF_TOKEN Authorization is not forwarded across a cross-origin redirect', async (t) => {
  let sinkHits = 0;
  let sinkAuthorization = null;
  const sink = http.createServer((req, res) => {
    sinkHits += 1;
    sinkAuthorization = req.headers.authorization || null;
    res.end('followed');
  });
  const sinkPort = await listen(sink);
  t.after(() => close(sink));

  const redirector = http.createServer((req, res) => {
    res.writeHead(302, { Location: `http://127.0.0.1:${sinkPort}/cdn` });
    res.end('redirect');
  });
  const redirectPort = await listen(redirector);
  t.after(() => close(redirector));

  const result = await performSecretRequest({
    url: `http://127.0.0.1:${redirectPort}/resolve/model.bin`,
    secretValue: FAKE_HF_TOKEN,
  });

  assert.equal(result.status, 302);
  assert.equal(JSON.stringify(result).includes(FAKE_HF_TOKEN), false);
  assert.equal('location' in result, false);
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(sinkHits, 0);
  assert.equal(sinkAuthorization, null);
});

test('whoami summary prints status, username, account type, and orgs without leaking other fields', () => {
  assert.equal(HF_WHOAMI_URL, 'https://huggingface.co/api/whoami-v2');
  const body = JSON.stringify({
    type: 'user',
    name: 'alice',
    email: 'alice@example.com',
    token: FAKE_HF_TOKEN,
    orgs: [{ name: 'org-a' }, { name: 'org-b' }],
  });
  const summary = summarizeWhoami(200, body, 'OK');
  assert.equal(
    summary,
    ['HTTP 200 OK', 'username: alice', 'account type: user', 'orgs: org-a, org-b'].join('\n'),
  );
  assert.equal(summary.includes(FAKE_HF_TOKEN), false);
  assert.equal(summary.includes('alice@example.com'), false);

  assert.equal(
    summarizeWhoami(200, JSON.stringify({ name: 'bob', type: 'org', orgs: [] }), 'OK'),
    ['HTTP 200 OK', 'username: bob', 'account type: org', 'orgs: (none)'].join('\n'),
  );
  assert.equal(summarizeWhoami(401, '{"error":"bad"}', 'Unauthorized'), 'HTTP 401 Unauthorized');
  assert.match(summarizeWhoami(200, 'not-json', 'OK'), /not valid JSON/);
});

test('Hugging Face setup doc and verification helper stay secret-free and cover the required services', async () => {
  const doc = await fs.readFile(
    new URL('../docs/HUGGINGFACE_SETUP.md', import.meta.url),
    'utf8',
  );
  for (const needle of [
    'HF_TOKEN',
    'https://huggingface.co',
    'https://router.huggingface.co',
    'https://api.endpoints.huggingface.cloud',
    'https://datasets-server.huggingface.co',
    'https://huggingface.co/mcp',
    'X-HF-Authorization',
    'hf.space',
    'hf.jobs',
    'api-inference.huggingface.co',
    'cas-server.xethub.hf.co',
    'cas-server.xethub-eu.hf.co',
    'transfer.xethub.hf.co',
    'cdn-lfs-us-1.hf.co',
    'us.aws.cdn.hf.co',
    'us.gcp.cdn.hf.co',
    'cas-bridge.xethub.hf.co',
    '{{HF_TOKEN}}',
    'Read',
    'Write',
    'Fine-grained',
  ]) {
    assert.ok(doc.includes(needle), `docs/HUGGINGFACE_SETUP.md must mention ${needle}`);
  }
  const lower = doc.toLowerCase();
  for (const word of [
    'global',
    'gated',
    'datasets',
    'spaces',
    'zerogpu',
    'jobs',
    'endpoints',
    'webhooks',
    'no wildcards',
  ]) {
    assert.ok(lower.includes(word), `docs/HUGGINGFACE_SETUP.md must mention ${word}`);
  }

  const helper = await fs.readFile(new URL('../src/verify-hf-token.mjs', import.meta.url), 'utf8');
  assert.ok(helper.includes('/mcp-api/use'));
  assert.ok(helper.includes('/api/whoami-v2'));
  assert.equal(helper.includes('/reveal'), false);
  assert.equal(helper.includes('/api/secrets'), false);
});
