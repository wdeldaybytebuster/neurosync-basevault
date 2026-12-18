import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  decrypt,
  derivePassphraseKey,
  unwrapMasterKey,
  wipe,
} from '../src/crypto.mjs';
import { performSecretRequest } from '../src/outbound.mjs';
import { Vault } from '../src/vault.mjs';

function wrapAad(vaultId, method) {
  return `secrets-manager:v1:${vaultId}:master:${method}`;
}

function secretAad(vaultId, secret) {
  return `secrets-manager:v1:${vaultId}:secret:${secret.id}:${
    secret.projectId ?? 'global'
  }:${secret.name}`;
}

async function makeVault(t, options = { keyCode: true }) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-vault-test-'));
  const file = path.join(dir, 'vault.json');
  const created = await Vault.create(file, options);
  t.after(async () => {
    await created.vault.flushUsage();
    await fs.rm(dir, { recursive: true, force: true });
  });
  return { ...created, dir, file };
}

test('both unlock methods work and wrong credentials are rejected', async (t) => {
  const passphrase = 'correct horse battery staple';
  const { vault, keyCode } = await makeVault(t, { passphrase, keyCode: true });

  assert.deepEqual(vault.configuredMethods().sort(), ['keycode', 'passphrase']);
  vault.lock();
  assert.equal(vault.isUnlocked, false);

  await assert.rejects(
    vault.unlock({ method: 'passphrase', credential: 'incorrect passphrase' }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );

  await vault.unlock({ method: 'passphrase', credential: passphrase });
  assert.equal(vault.isUnlocked, true);
  vault.lock();

  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );

  await vault.unlock({ method: 'keycode', credential: keyCode });
  assert.equal(vault.isUnlocked, true);
});

test('projects scope secrets, global is shared, and project scope wins on name conflicts', async (t) => {
  const { vault } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  const beta = await vault.createProject('Beta');

  await vault.createSecret({ name: 'ALPHA_KEY', value: 'alpha-secret', projectId: alpha.id });
  await vault.createSecret({ name: 'BETA_KEY', value: 'beta-secret', projectId: beta.id });
  await vault.createSecret({ name: 'GLOBAL_KEY', value: 'global-secret', projectId: null });
  await vault.createSecret({ name: 'SHARED', value: 'project-shared', projectId: alpha.id });
  await vault.createSecret({ name: 'SHARED', value: 'global-shared', projectId: null });

  const alphaList = vault.listForAgent('Alpha');
  assert.deepEqual(
    alphaList.secrets.map((item) => `${item.name}:${item.scope}`),
    ['ALPHA_KEY:project', 'GLOBAL_KEY:global', 'SHARED:global', 'SHARED:project'],
  );

  const betaList = vault.listForAgent('Beta');
  assert.deepEqual(
    betaList.secrets.map((item) => `${item.name}:${item.scope}`),
    ['BETA_KEY:project', 'GLOBAL_KEY:global', 'SHARED:global'],
  );

  assert.equal(vault.resolveSecret('Alpha', 'SHARED').scope, 'project');
  assert.equal(vault.resolveSecret('Beta', 'SHARED').scope, 'global');
  assert.equal(vault.resolveSecret('Alpha', 'GLOBAL_KEY').scope, 'global');

  assert.throws(
    () => vault.resolveSecret('Beta', 'ALPHA_KEY'),
    (error) => error.code === 'NOT_FOUND',
  );
});

test('moving and deleting projects re-encrypts without losing or leaking values', async (t) => {
  const { vault, file } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  const beta = await vault.createProject('Beta');
  const secret = await vault.createSecret({
    name: 'MOVE_ME',
    value: 'move-secret-value',
    projectId: alpha.id,
    allowedOrigins: ['https://api.example.test'],
  });

  await vault.updateSecret(secret.id, { projectId: beta.id, name: 'MOVED' });
  assert.deepEqual(
    vault.listForAgent('Beta').secrets.map((item) => item.name),
    ['MOVED'],
  );
  assert.equal(
    vault.resolveForUse('Beta', 'MOVED', 'https://api.example.test').value,
    'move-secret-value',
  );

  const result = await vault.deleteProject(beta.id);
  assert.equal(result.movedSecrets, 1);
  assert.equal(
    vault.resolveForUse('Alpha', 'MOVED', 'https://api.example.test').scope,
    'global',
  );
  assert.equal(
    vault.resolveForUse('Alpha', 'MOVED', 'https://api.example.test').value,
    'move-secret-value',
  );

  const raw = await fs.readFile(file, 'utf8');
  assert.equal(raw.includes('move-secret-value'), false);
  assert.equal(raw.includes('"value"'), false);
});

test('listing output never contains values, and use-by-name does not return the plaintext', async (t) => {
  const { vault } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  const secretValue = 'super-secret-value-123';
  const secret = await vault.createSecret({
    name: 'API_KEY',
    value: secretValue,
    projectId: alpha.id,
  });
  await vault.createSecret({ name: 'GLOBAL_API_KEY', value: 'global-value', projectId: null });

  const listing = vault.listForAgent('Alpha');
  assert.equal(JSON.stringify(listing).includes(secretValue), false);
  assert.equal(JSON.stringify(vault.listSecrets()).includes(secretValue), false);
  assert.equal(JSON.stringify(vault.listProjects()).includes(secretValue), false);

  let receivedAuthorization = null;
  const server = http.createServer((req, res) => {
    receivedAuthorization = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ authorization: req.headers.authorization }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  await vault.updateSecret(secret.id, {
    allowedOrigins: [`http://127.0.0.1:${port}`],
  });

  const plaintext = vault.resolveForUse('Alpha', 'API_KEY', `http://127.0.0.1:${port}`).value;
  const result = await performSecretRequest({
    url: `http://127.0.0.1:${port}/echo`,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
    secretValue: plaintext,
  });

  assert.equal(receivedAuthorization, `Bearer ${secretValue}`);
  assert.equal(result.status, 200);
  assert.equal(JSON.stringify(result).includes(secretValue), false);
  assert.match(result.body, /\[REDACTED\]/);
});

test('use-by-name requires an explicitly allowed destination and has no retrieval method', async (t) => {
  const { vault } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  const secret = await vault.createSecret({
    name: 'DESTINATION_KEY',
    value: 'destination-secret',
    projectId: alpha.id,
    allowedOrigins: ['https://api.example.com'],
  });

  assert.equal(
    vault.resolveForUse('Alpha', 'DESTINATION_KEY', 'https://api.example.com').value,
    'destination-secret',
  );
  assert.throws(
    () => vault.resolveForUse('Alpha', 'DESTINATION_KEY', 'https://evil.example'),
    (error) => error.code === 'DESTINATION_NOT_ALLOWED',
  );

  await vault.updateSecret(secret.id, { allowedOrigins: [] });
  assert.throws(
    () => vault.resolveForUse('Alpha', 'DESTINATION_KEY', 'https://api.example.com'),
    (error) => error.code === 'DESTINATION_NOT_ALLOWED',
  );
  await assert.rejects(
    vault.updateSecret(secret.id, { allowedOrigins: ['https://api.example.com/v1'] }),
    (error) => error.code === 'VALIDATION',
  );
  await assert.rejects(
    vault.updateSecret(secret.id, { allowedOrigins: ['http://api.example.com'] }),
    (error) => error.code === 'VALIDATION',
  );

  assert.equal(vault.retrieveForAgent, undefined);
  assert.deepEqual(vault.revealSecretById(secret.id), {
    id: secret.id,
    name: 'DESTINATION_KEY',
    projectId: alpha.id,
    value: 'destination-secret',
  });
  vault.lock();
  assert.throws(
    () => vault.revealSecretById(secret.id),
    (error) => error.code === 'LOCKED',
  );
});

test('use-by-name rejects values that cannot be represented in an HTTP header', async () => {
  await assert.rejects(
    performSecretRequest({
      url: 'https://example.invalid/',
      secretValue: 'line-one\nline-two',
    }),
    /HTTP header/,
  );
  await assert.rejects(
    performSecretRequest({
      url: 'https://example.invalid/',
      secretValue: 'valid-secret',
      headers: { 'X-Test': 'bad\r\nvalue' },
    }),
    /line breaks/,
  );
  await assert.rejects(
    performSecretRequest({
      url: 'https://example.invalid/',
      secretValue: 'x'.repeat(9000),
    }),
    /too large/,
  );
});

test('the vault must be unlocked for reads, writes, and use-by-name', async (t) => {
  const { vault } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  await vault.createSecret({ name: 'LOCKED_KEY', value: 'locked-value', projectId: alpha.id });

  vault.lock();
  assert.throws(() => vault.listForAgent('Alpha'), (error) => error.code === 'LOCKED');
  assert.throws(
    () => vault.resolveSecret('Alpha', 'LOCKED_KEY'),
    (error) => error.code === 'LOCKED',
  );
  assert.throws(
    () => vault.resolveForUse('Alpha', 'LOCKED_KEY', 'https://api.example.test'),
    (error) => error.code === 'LOCKED',
  );
  await assert.rejects(
    vault.createSecret({ name: 'ANOTHER', value: 'x' }),
    (error) => error.code === 'LOCKED',
  );
});

test('passphrase-only and key-code-only vaults can both be created', async (t) => {
  const passphraseOnly = await makeVault(t, { passphrase: 'only a passphrase here', keyCode: false });
  assert.deepEqual(passphraseOnly.vault.configuredMethods(), ['passphrase']);
  assert.equal(passphraseOnly.keyCode, null);

  const keyCodeOnly = await makeVault(t, { passphrase: null, keyCode: true });
  assert.deepEqual(keyCodeOnly.vault.configuredMethods(), ['keycode']);
  assert.match(keyCodeOnly.keyCode, /^SVK1-/);
});

test('deleting a project refuses global name collisions by default and renames on request', async (t) => {
  const { vault, file } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  const beta = await vault.createProject('Beta');

  await vault.createSecret({
    name: 'SHARED',
    value: 'project-value',
    projectId: alpha.id,
    allowedOrigins: ['https://api.example.test'],
  });
  await vault.createSecret({ name: 'ONLY_PROJECT', value: 'only-value', projectId: alpha.id });
  await vault.createSecret({ name: 'SHARED', value: 'global-value', projectId: null });
  await vault.createSecret({ name: 'SHARED_Alpha', value: 'renamed-global', projectId: null });
  await vault.createSecret({ name: 'GLOBAL_ONLY', value: 'unrelated', projectId: null });

  const before = await fs.readFile(file);
  await assert.rejects(
    vault.deleteProject(alpha.id),
    (error) =>
      error.code === 'PROJECT_DELETE_COLLISION' &&
      error.details?.collisions?.length === 1 &&
      error.details.collisions[0] === 'SHARED',
  );
  // A refusal must leave the file byte-identical and the project in place.
  assert.deepEqual(await fs.readFile(file), before);
  assert.equal(vault.listProjects().some((project) => project.id === alpha.id), true);

  const result = await vault.deleteProject(alpha.id, { onCollision: 'rename' });
  assert.equal(result.movedSecrets, 2);
  assert.equal(result.renamed, 1);

  const listing = vault.listForAgent('Beta');
  assert.deepEqual(
    listing.secrets.map((item) => `${item.name}:${item.scope}`),
    [
      'GLOBAL_ONLY:global',
      'ONLY_PROJECT:global',
      'SHARED:global',
      'SHARED_Alpha:global',
      'SHARED_Alpha_2:global',
    ],
  );
  // No duplicate name:scope pairs.
  assert.equal(
    new Set(listing.secrets.map((item) => `${item.name}:${item.scope}`)).size,
    listing.secrets.length,
  );
  // The renamed secret decrypts under its new global AAD.
  assert.equal(
    vault.resolveForUse('Beta', 'SHARED_Alpha_2', 'https://api.example.test').value,
    'project-value',
  );
  assert.equal(vault.listProjects().some((project) => project.id === alpha.id), false);
});

test('a malformed key code is a validation error, not a bad credential', async (t) => {
  const { vault, keyCode } = await makeVault(t, {
    passphrase: 'a long enough passphrase',
    keyCode: true,
  });

  const malformed = 'SVK1-UUUU-UUUU-UUUU-UUUU';
  await assert.rejects(
    vault.verifyCredential({ method: 'keycode', credential: malformed }),
    (error) => error.code === 'VALIDATION' && /U is excluded/.test(error.message),
  );
  await assert.rejects(
    vault.verifyCredential({ method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  assert.equal(await vault.verifyCredential({ method: 'keycode', credential: keyCode }), true);

  vault.lock();
  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: malformed }),
    (error) => error.code === 'VALIDATION' && /U is excluded/.test(error.message),
  );
  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  await vault.unlock({ method: 'keycode', credential: keyCode });
  assert.equal(vault.isUnlocked, true);
});

test('agent tokens are hashed at rest, project-scoped, and revocable', async (t) => {
  const { vault, file, dir } = await makeVault(t);
  const alpha = await vault.createProject('Alpha');
  await vault.createProject('Beta');

  const created = await vault.createAgent({ name: 'build-bot', projects: [alpha.id] });
  assert.match(created.token, /^sva_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}$/);
  assert.equal(created.agent.tokenId, created.token.split('_')[1]);

  // The plaintext token must never be written to vault.json.
  const raw = await fs.readFile(file, 'utf8');
  assert.equal(raw.includes(created.token), false);
  // The secret half may itself contain `_` (base64url), so slice it by position.
  assert.equal(raw.includes(created.token.slice(21)), false);
  assert.equal(raw.includes('"tokenHash"'), true);

  const agent = vault.authorizeAgentToken(created.token);
  assert.equal(agent.name, 'build-bot');
  assert.equal(vault.assertAgentProject(agent, 'Alpha').project.id, alpha.id);
  assert.throws(
    () => vault.assertAgentProject(agent, 'Beta'),
    (error) => error.code === 'PROJECT_NOT_ALLOWED',
  );
  assert.throws(
    () => vault.authorizeAgentToken('sva_0000000000000000_wrong-secret-value'),
    (error) => error.code === 'AGENT_UNAUTHORIZED',
  );

  // An agent with no projects may still use the Global scope.
  const globalAgent = await vault.createAgent({ name: 'global-only', projects: [] });
  const globalRecord = vault.authorizeAgentToken(globalAgent.token);
  assert.equal(vault.assertAgentProject(globalRecord, undefined).globalOnly, true);
  assert.equal(vault.assertAgentProject(globalRecord, null).globalOnly, true);
  assert.equal(vault.assertAgentProject(globalRecord, 'global').globalOnly, true);
  assert.throws(
    () => vault.assertAgentProject(globalRecord, 'Alpha'),
    (error) => error.code === 'PROJECT_NOT_ALLOWED',
  );

  await vault.revokeAgent(agent.id);
  assert.throws(
    () => vault.authorizeAgentToken(created.token),
    (error) => error.code === 'AGENT_UNAUTHORIZED',
  );

  // Usage tracking is non-authoritative: it never rewrites the vault.
  const before = await fs.readFile(file);
  vault.markAgentUsed(agent.id);
  await vault.flushUsage();
  assert.deepEqual(await fs.readFile(file), before);
  const usage = JSON.parse(await fs.readFile(path.join(dir, 'usage.json'), 'utf8'));
  assert.equal(typeof usage.agents[agent.id], 'string');
});

test('rotation switches passphrase to key code and retires the old credentials', async (t) => {
  const oldPassphrase = 'old passphrase with plenty of length';
  const { vault, keyCode: oldKeyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  const origin = 'https://api.example.test';
  await vault.createSecret({
    name: 'ROTATE_PASS_TO_CODE',
    value: 'rotation-value',
    projectId: null,
    allowedOrigins: [origin],
  });
  const before = JSON.parse(await fs.readFile(file, 'utf8'));

  const result = await vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'keycode' },
  });

  assert.equal(result.ok, true);
  assert.deepEqual(result.methods, ['keycode']);
  assert.match(result.keyCode, /^SVK1-/);
  assert.notEqual(result.keyCode, oldKeyCode);

  const after = JSON.parse(await fs.readFile(file, 'utf8'));
  // rotateMasterKey was false: only the wrapping changed, not the ciphertext.
  assert.deepEqual(after.secrets, before.secrets);
  assert.equal(after.kdf.passphrase, undefined);
  assert.equal(after.wrapped.passphrase, undefined);
  assert.equal(typeof after.kdf.keycode.salt, 'string');

  await assert.rejects(
    vault.unlock({ method: 'passphrase', credential: oldPassphrase }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: oldKeyCode }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );

  const fresh = await Vault.load(file);
  await fresh.unlock({ method: 'keycode', credential: result.keyCode });
  assert.equal(fresh.resolveForUse(null, 'ROTATE_PASS_TO_CODE', origin).value, 'rotation-value');
  await fresh.flushUsage();
});

test('rotation switches key code to passphrase and retires the old key code', async (t) => {
  const newPassphrase = 'new passphrase with plenty of length';
  const { vault, keyCode: oldKeyCode, file } = await makeVault(t, {
    passphrase: null,
    keyCode: true,
  });
  const origin = 'https://api.example.test';
  await vault.createSecret({
    name: 'ROTATE_CODE_TO_PASS',
    value: 'code-to-pass-value',
    projectId: null,
    allowedOrigins: [origin],
  });

  const result = await vault.rotateCredential({
    current: { method: 'keycode', credential: oldKeyCode },
    next: { method: 'passphrase', passphrase: newPassphrase },
  });

  assert.equal(result.ok, true);
  assert.deepEqual(result.methods, ['passphrase']);
  assert.equal(result.keyCode, undefined);

  const record = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(record.kdf.keycode, undefined);
  assert.equal(typeof record.kdf.passphrase.salt, 'string');

  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: oldKeyCode }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );

  const fresh = await Vault.load(file);
  await fresh.unlock({ method: 'passphrase', credential: newPassphrase });
  assert.equal(fresh.resolveForUse(null, 'ROTATE_CODE_TO_PASS', origin).value, 'code-to-pass-value');
  await fresh.flushUsage();
});

test('rotating one method without the master key leaves the secondary slot untouched', async (t) => {
  const oldPassphrase = 'no master key old passphrase';
  const newPassphrase = 'no master key new passphrase';
  const origin = 'https://api.example.test';
  const { vault, keyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  await vault.createSecret({
    name: 'SECONDARY_UNTOUCHED',
    value: 'secondary-untouched-value',
    projectId: null,
    allowedOrigins: [origin],
  });
  const before = JSON.parse(await fs.readFile(file, 'utf8'));

  const result = await vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'passphrase', passphrase: newPassphrase },
  });

  assert.equal(result.ok, true);
  assert.deepEqual(result.methods, ['passphrase', 'keycode']);
  assert.equal(result.keyCode, undefined);

  const after = JSON.parse(await fs.readFile(file, 'utf8'));
  // The key-code slot and every secret ciphertext are byte-for-byte unchanged.
  assert.deepEqual(after.kdf.keycode, before.kdf.keycode);
  assert.deepEqual(after.wrapped.keycode, before.wrapped.keycode);
  assert.deepEqual(after.secrets, before.secrets);

  const viaPassphrase = await Vault.load(file);
  await viaPassphrase.unlock({ method: 'passphrase', credential: newPassphrase });
  assert.equal(viaPassphrase.resolveForUse(null, 'SECONDARY_UNTOUCHED', origin).value, 'secondary-untouched-value');
  await viaPassphrase.flushUsage();

  const viaRecovery = await Vault.load(file);
  await viaRecovery.unlock({ method: 'keycode', credential: keyCode });
  assert.equal(viaRecovery.resolveForUse(null, 'SECONDARY_UNTOUCHED', origin).value, 'secondary-untouched-value');
  await viaRecovery.flushUsage();
});

test('master-key rotation re-encrypts secrets and regenerates the recovery key code', async (t) => {
  const oldPassphrase = 'master rotation old passphrase';
  const newPassphrase = 'master rotation new passphrase';
  const origin = 'https://api.example.test';
  const { vault, keyCode: oldKeyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  const created = await vault.createSecret({
    name: 'MASTER_ROTATE_ME',
    value: 'master-rotation-value',
    projectId: null,
    allowedOrigins: [origin],
  });
  const vaultId = vault.vaultId;

  // Capture the retired master key before rotation so we can prove that new
  // ciphertext records cannot be opened with it.
  const oldKdf = { ...vault.data.kdf.passphrase };
  const oldKek = await derivePassphraseKey(
    oldPassphrase,
    Buffer.from(oldKdf.salt, 'base64'),
    oldKdf,
  );
  const oldMasterKey = unwrapMasterKey(
    oldKek,
    vault.data.wrapped.passphrase,
    wrapAad(vaultId, 'passphrase'),
  );
  wipe(oldKek);
  t.after(() => wipe(oldMasterKey));

  const result = await vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'passphrase', passphrase: newPassphrase },
    rotateMasterKey: true,
    secondary: { action: 'regenerateRecovery' },
  });

  assert.equal(result.ok, true);
  assert.deepEqual(result.methods.sort(), ['keycode', 'passphrase']);
  assert.match(result.keyCode, /^SVK1-/);
  assert.notEqual(result.keyCode, oldKeyCode);
  assert.equal(result.secondaryDropped, undefined);

  const record = JSON.parse(await fs.readFile(file, 'utf8'));
  const metaSecret = record.meta.secrets.find((secret) => secret.id === created.id);
  const cipher = record.secrets.find((secret) => secret.id === created.id);
  assert.equal(typeof metaSecret.name, 'string');
  assert.throws(() => decrypt(oldMasterKey, cipher, secretAad(vaultId, metaSecret)));

  const viaPassphrase = await Vault.load(file);
  await viaPassphrase.unlock({ method: 'passphrase', credential: newPassphrase });
  assert.equal(viaPassphrase.resolveForUse(null, 'MASTER_ROTATE_ME', origin).value, 'master-rotation-value');
  await viaPassphrase.flushUsage();

  const viaRecovery = await Vault.load(file);
  await viaRecovery.unlock({ method: 'keycode', credential: result.keyCode });
  assert.equal(viaRecovery.resolveForUse(null, 'MASTER_ROTATE_ME', origin).value, 'master-rotation-value');
  await assert.rejects(
    viaRecovery.unlock({ method: 'keycode', credential: oldKeyCode }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  await viaRecovery.flushUsage();
});

test('master-key rotation can rewrap the secondary key code instead of regenerating it', async (t) => {
  const oldPassphrase = 'rewrap old passphrase value';
  const newPassphrase = 'rewrap new passphrase value';
  const origin = 'https://api.example.test';
  const { vault, keyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  await vault.createSecret({
    name: 'REWRAP_SECONDARY',
    value: 'rewrap-value',
    projectId: null,
    allowedOrigins: [origin],
  });

  const result = await vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'passphrase', passphrase: newPassphrase },
    rotateMasterKey: true,
    secondary: { action: 'rewrap', method: 'keycode', credential: keyCode },
  });

  assert.equal(result.ok, true);
  assert.deepEqual(result.methods.sort(), ['keycode', 'passphrase']);
  assert.equal(result.keyCode, undefined);
  assert.equal(result.secondaryDropped, undefined);

  const viaPassphrase = await Vault.load(file);
  await viaPassphrase.unlock({ method: 'passphrase', credential: newPassphrase });
  assert.equal(viaPassphrase.resolveForUse(null, 'REWRAP_SECONDARY', origin).value, 'rewrap-value');
  await viaPassphrase.flushUsage();

  // The original recovery key code now unwraps the new master key.
  const viaRecovery = await Vault.load(file);
  await viaRecovery.unlock({ method: 'keycode', credential: keyCode });
  assert.equal(viaRecovery.resolveForUse(null, 'REWRAP_SECONDARY', origin).value, 'rewrap-value');
  await viaRecovery.flushUsage();
});

test('master-key rotation refuses to strand a secondary slot without an action', async (t) => {
  const oldPassphrase = 'required slot old passphrase';
  const newPassphrase = 'required slot new passphrase';
  const origin = 'https://api.example.test';
  const { vault, keyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  await vault.createSecret({
    name: 'SECONDARY_REQUIRED',
    value: 'secondary-required-value',
    projectId: null,
    allowedOrigins: [origin],
  });
  const before = await fs.readFile(file);

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphrase },
      rotateMasterKey: true,
    }),
    (error) =>
      error.code === 'SECONDARY_SLOT_REQUIRED' && error.details?.method === 'keycode',
  );

  assert.deepEqual(await fs.readFile(file), before);
  // The old credential and the untouched secondary still work in memory.
  assert.equal(vault.resolveForUse(null, 'SECONDARY_REQUIRED', origin).value, 'secondary-required-value');
  assert.equal(await vault.verifyCredential({ method: 'keycode', credential: keyCode }), true);
});

test('explicit drop removes the secondary recovery slot and reports it', async (t) => {
  const oldPassphrase = 'drop old passphrase value';
  const newPassphrase = 'drop new passphrase value';
  const origin = 'https://api.example.test';
  const { vault, keyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  await vault.createSecret({
    name: 'DROP_RECOVERY',
    value: 'drop-value',
    projectId: null,
    allowedOrigins: [origin],
  });

  const result = await vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'passphrase', passphrase: newPassphrase },
    rotateMasterKey: true,
    secondary: { action: 'drop' },
  });

  assert.equal(result.ok, true);
  assert.equal(result.secondaryDropped, true);
  assert.deepEqual(result.methods, ['passphrase']);

  const record = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(record.kdf.keycode, undefined);
  assert.equal(record.wrapped.keycode, undefined);

  await assert.rejects(
    vault.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );

  const fresh = await Vault.load(file);
  await fresh.unlock({ method: 'passphrase', credential: newPassphrase });
  assert.equal(fresh.resolveForUse(null, 'DROP_RECOVERY', origin).value, 'drop-value');
  await fresh.flushUsage();
});

test('a failed rotation leaves the vault file byte-identical', async (t) => {
  const oldPassphrase = 'failure old passphrase value';
  const newPassphrase = 'failure new passphrase value';
  const { vault, keyCode, file } = await makeVault(t, {
    passphrase: oldPassphrase,
    keyCode: true,
  });
  await vault.createSecret({
    name: 'FAILED_ROTATION',
    value: 'failure-value',
    projectId: null,
    allowedOrigins: ['https://api.example.test'],
  });
  const before = await fs.readFile(file);

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: 'not the right passphrase' },
      next: { method: 'passphrase', passphrase: newPassphrase },
    }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  assert.deepEqual(await fs.readFile(file), before);

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'keycode', credential: 'SVK1-UUUU-UUUU-UUUU-UUUU' },
      next: { method: 'passphrase', passphrase: newPassphrase },
    }),
    (error) => error.code === 'VALIDATION',
  );
  assert.deepEqual(await fs.readFile(file), before);

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphrase },
      rotateMasterKey: true,
      secondary: { action: 'rewrap', method: 'keycode', credential: 'SVK1-0000-0000-0000-0000' },
    }),
    (error) => error.code === 'BAD_CREDENTIAL',
  );
  assert.deepEqual(await fs.readFile(file), before);

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: 'short' },
    }),
    (error) => error.code === 'VALIDATION',
  );
  assert.deepEqual(await fs.readFile(file), before);

  assert.equal(await vault.verifyCredential({ method: 'keycode', credential: keyCode }), true);
});

test('R2: concurrent rotateCredential calls serialize with ROTATION_IN_PROGRESS and detect master-key drift', async (t) => {
  const oldPassphrase = 'concurrent rotate old passphrase';
  const newPassphraseA = 'concurrent rotate new passphrase A';
  const newPassphraseB = 'concurrent rotate new passphrase B';
  const { vault, file } = await makeVault(t, { passphrase: oldPassphrase, keyCode: false });

  await vault.createSecret({
    name: 'SERIAL_ROTATE_SECRET',
    value: 'serial-rotate-value',
    projectId: null,
    allowedOrigins: ['https://api.example.test'],
  });

  const first = vault.rotateCredential({
    current: { method: 'passphrase', credential: oldPassphrase },
    next: { method: 'passphrase', passphrase: newPassphraseA },
    rotateMasterKey: true,
  });

  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: oldPassphrase },
      next: { method: 'passphrase', passphrase: newPassphraseB },
      rotateMasterKey: true,
    }),
    (error) => error.code === 'ROTATION_IN_PROGRESS',
  );

  const res = await first;
  assert.equal(res.ok, true);

  // If the master-key generation advances across an await inside rotateCredential,
  // it must fail cleanly with CONFLICT instead of CORRUPT.
  const origDerive = vault._masterKeyFor.bind(vault);
  vault._masterKeyFor = async (...args) => {
    const key = await origDerive(...args);
    vault._masterKeyGeneration += 1;
    return key;
  };
  await assert.rejects(
    vault.rotateCredential({
      current: { method: 'passphrase', credential: newPassphraseA },
      next: { method: 'passphrase', passphrase: newPassphraseB },
      rotateMasterKey: true,
    }),
    (error) => error.code === 'CONFLICT',
  );

  const fresh = await Vault.load(file);
  await fresh.unlock({ method: 'passphrase', credential: newPassphraseA });
  assert.equal(
    fresh.resolveForUse(null, 'SERIAL_ROTATE_SECRET', 'https://api.example.test').value,
    'serial-rotate-value',
  );
  await fresh.flushUsage();
});

test('R3: lock() racing an in-flight unlock or verifyCredential fails closed via lockGeneration', async (t) => {
  const passphrase = 'lock generation boundary passphrase';
  const { vault } = await makeVault(t, { passphrase, keyCode: false });

  // VerifyCredential racing lock():
  const verifyPromise = vault.verifyCredential({ method: 'passphrase', credential: passphrase });
  vault.lock();
  await assert.rejects(verifyPromise, (error) => error.code === 'LOCKED');
  assert.equal(vault.isUnlocked, false);

  // Unlock racing lock() (including when vault starts already locked!):
  const genBefore = vault.lockGeneration;
  const unlockPromise = vault.unlock({ method: 'passphrase', credential: passphrase });
  vault.lock();
  assert.ok(vault.lockGeneration > genBefore);
  await assert.rejects(unlockPromise, (error) => error.code === 'LOCKED');
  assert.equal(vault.isUnlocked, false);
});

test('R5 & R12: mutations roll back cleanly on persist failure and deleteSecret removes usage', async (t) => {
  const { vault, file } = await makeVault(t);
  const project = await vault.createProject('Existing');
  const existingSecret = await vault.createSecret({
    name: 'EXISTING_SECRET',
    value: 'existing-secret-value',
    projectId: project.id,
    allowedOrigins: ['https://api.example.test'],
  });
  const collisionGlobal = await vault.createSecret({
    name: 'COLLISION',
    value: 'global-collision-value',
    projectId: null,
  });
  const collisionProject = await vault.createSecret({
    name: 'COLLISION',
    value: 'project-collision-value',
    projectId: project.id,
  });
  const agent = await vault.createAgent({ name: 'existing-agent', projects: [project.id] });
  vault.markSecretUsed(existingSecret.id);
  vault.markAgentUsed(agent.agent.id);

  const beforeFile = await fs.readFile(file);
  const snapshotData = () => JSON.stringify(vault.data);
  const originalPersist = vault._persist.bind(vault);
  vault._persist = async () => {
    throw new Error('simulated disk full');
  };

  const snap1 = snapshotData();
  await assert.rejects(vault.createProject('RolledBackProj'), /simulated disk full/);
  assert.equal(snapshotData(), snap1);

  await assert.rejects(vault.renameProject(project.id, 'RenamedFail'), /simulated disk full/);
  assert.equal(snapshotData(), snap1);

  await assert.rejects(
    vault.createSecret({ name: 'FAIL_SECRET', value: 'x', projectId: project.id }),
    /simulated disk full/,
  );
  assert.equal(snapshotData(), snap1);

  await assert.rejects(
    vault.updateSecret(existingSecret.id, { name: 'FAIL_RENAME', value: 'new-val' }),
    /simulated disk full/,
  );
  assert.equal(snapshotData(), snap1);

  await assert.rejects(vault.deleteSecret(existingSecret.id), /simulated disk full/);
  assert.equal(snapshotData(), snap1);
  assert.ok(vault.usage.secrets[existingSecret.id], 'usage must remain when deleteSecret rolls back');

  await assert.rejects(vault.createAgent({ name: 'fail-agent', projects: [project.id] }), /simulated disk full/);
  assert.equal(snapshotData(), snap1);

  await assert.rejects(vault.updateAgentProjects(agent.agent.id, []), /simulated disk full/);
  assert.equal(snapshotData(), snap1);

  await assert.rejects(vault.revokeAgent(agent.agent.id), /simulated disk full/);
  assert.equal(snapshotData(), snap1);

  await assert.rejects(vault.deleteAgent(agent.agent.id), /simulated disk full/);
  assert.equal(snapshotData(), snap1);
  assert.ok(vault.usage.agents[agent.agent.id], 'usage must remain when deleteAgent rolls back');

  await assert.rejects(
    vault.deleteProject(project.id, { onCollision: 'rename' }),
    /simulated disk full/,
  );
  assert.equal(snapshotData(), snap1);
  assert.deepEqual(await fs.readFile(file), beforeFile);

  // Restore _persist and verify decrypt/resolve still works and R12 cleans usage.secrets[id].
  vault._persist = originalPersist;
  assert.equal(
    vault.resolveForUse('Existing', 'EXISTING_SECRET', 'https://api.example.test').value,
    'existing-secret-value',
  );
  assert.equal(vault.revealSecretById(collisionGlobal.id).value, 'global-collision-value');
  assert.equal(vault.revealSecretById(collisionProject.id).value, 'project-collision-value');

  await vault.deleteSecret(existingSecret.id);
  assert.equal(vault.usage.secrets[existingSecret.id], undefined);
});

test('pending secrets enforce scaffold invariants, block decrypt/use, survive rotation & project deletion, and promote cleanly', async (t) => {
  const passphrase = 'pending secret lifecycle passphrase';
  const { vault, file } = await makeVault(t, { passphrase, keyCode: true });
  const alpha = await vault.createProject('Alpha');
  const beta = await vault.createProject('Beta');
  await vault.createSecret({
    name: 'READY_ALPHA',
    value: 'ready-alpha-value',
    projectId: alpha.id,
    allowedOrigins: ['https://alpha.example.test'],
  });
  await vault.createSecret({
    name: 'READY_GLOBAL',
    value: 'ready-global-value',
    projectId: null,
  });

  // Global scaffolding is refused.
  for (const globalScope of [null, undefined, 'global']) {
    await assert.rejects(
      vault.scaffoldSecret({ name: 'BAD_GLOBAL', projectName: globalScope }),
      (error) => error.code === 'PROJECT_NOT_ALLOWED',
    );
  }

  // Invalid requestedBy / control characters in note are rejected.
  await assert.rejects(
    vault.scaffoldSecret({
      name: 'BAD_NOTE',
      projectName: 'Alpha',
      requestNote: 'line1\nline2',
    }),
    (error) => error.code === 'VALIDATION',
  );
  await assert.rejects(
    vault.scaffoldSecret({
      name: 'BAD_REQUESTER',
      projectName: 'Alpha',
      requestedBy: 'a'.repeat(65),
    }),
    (error) => error.code === 'VALIDATION',
  );

  const scaffolded = await vault.scaffoldSecret({
    name: 'PENDING_STRIPE_KEY',
    projectName: 'Alpha',
    allowedOrigins: ['https://api.stripe.com'],
    requestedBy: 'build-agent',
    requestNote: 'Needed for billing test',
  });
  assert.equal(scaffolded.project, 'Alpha');
  assert.equal(scaffolded.secret.status, 'pending');
  assert.equal(scaffolded.secret.requestedBy, 'build-agent');
  assert.equal(scaffolded.secret.requestNote, 'Needed for billing test');

  // Cannot overwrite either ready or pending secret via scaffoldSecret.
  await assert.rejects(
    vault.scaffoldSecret({ name: 'READY_ALPHA', projectName: 'Alpha' }),
    (error) => error.code === 'CONFLICT',
  );
  await assert.rejects(
    vault.scaffoldSecret({
      name: 'PENDING_STRIPE_KEY',
      projectName: 'Alpha',
      allowedOrigins: ['https://evil.example'],
    }),
    (error) => error.code === 'CONFLICT',
  );

  // Agent listing omits status on ready items and surfaces pending metadata on pending items.
  assert.deepEqual(vault.listForAgent(null).secrets, [
    { name: 'READY_GLOBAL', scope: 'global' },
  ]);
  assert.deepEqual(vault.listForAgent('Alpha').secrets, [
    {
      name: 'PENDING_STRIPE_KEY',
      scope: 'project',
      status: 'pending',
      requestedBy: 'build-agent',
      requestNote: 'Needed for billing test',
    },
    { name: 'READY_ALPHA', scope: 'project' },
    { name: 'READY_GLOBAL', scope: 'global' },
  ]);

  // All decrypt/use/reveal paths refuse pending secrets with SECRET_PENDING and keep vault unlocked.
  assert.throws(
    () => vault.revealSecretById(scaffolded.secret.id),
    (error) => error.code === 'SECRET_PENDING',
  );
  assert.throws(
    () => vault.resolveForUse('Alpha', 'PENDING_STRIPE_KEY', 'https://api.stripe.com'),
    (error) => error.code === 'SECRET_PENDING',
  );
  assert.throws(
    () =>
      vault.resolveManyForUse(
        'Alpha',
        ['READY_ALPHA', 'PENDING_STRIPE_KEY'],
        'https://alpha.example.test',
      ),
    (error) => error.code === 'SECRET_PENDING',
  );
  assert.equal(vault.isUnlocked, true);
  assert.equal(vault.usage.secrets[scaffolded.secret.id], undefined);

  // Master-key rotation skips decrypting pending entries cleanly.
  const rotated = await vault.rotateCredential({
    current: { method: 'passphrase', credential: passphrase },
    next: { method: 'passphrase', passphrase: 'new pending lifecycle passphrase' },
    rotateMasterKey: true,
    secondary: { action: 'regenerateRecovery' },
  });
  assert.equal(rotated.ok, true);
  assert.equal(
    vault.resolveForUse('Alpha', 'READY_ALPHA', 'https://alpha.example.test').value,
    'ready-alpha-value',
  );
  assert.equal(
    vault.listSecrets().find((item) => item.id === scaffolded.secret.id).status,
    'pending',
  );

  // Metadata-only update keeps pending state without touching ciphertext.
  const metaUpdated = await vault.updateSecret(scaffolded.secret.id, {
    name: 'PENDING_STRIPE_V2',
    allowedOrigins: ['https://api.stripe.com', 'https://uploads.stripe.com'],
  });
  assert.equal(metaUpdated.status, 'pending');
  assert.equal(metaUpdated.requestedBy, 'build-agent');
  assert.deepEqual(metaUpdated.allowedOrigins, [
    'https://api.stripe.com',
    'https://uploads.stripe.com',
  ]);

  // Also test deleting a project containing a pending entry: pending entries inside the
  // deleted project are removed cleanly rather than crashing or leaking into Global.
  const betaPending = await vault.scaffoldSecret({
    name: 'BETA_PENDING',
    projectName: 'Beta',
    requestedBy: 'beta-agent',
  });
  const betaReady = await vault.createSecret({
    name: 'BETA_READY',
    value: 'beta-ready-value',
    projectId: beta.id,
    allowedOrigins: ['https://beta.example.test'],
  });
  const deletedProject = await vault.deleteProject(beta.id);
  assert.equal(deletedProject.movedSecrets, 1);
  assert.equal(deletedProject.deletedPending, 1);
  assert.equal(vault.listSecrets().some((item) => item.id === betaPending.secret.id), false);
  assert.equal(
    vault.listSecrets().find((item) => item.id === betaReady.id).projectId,
    null,
  );

  // Persist-failure rollback while promoting pending -> ready leaves zero stale ciphertext keys.
  const originalPersist = vault._persist.bind(vault);
  vault._persist = async () => {
    throw new Error('simulated disk error');
  };
  await assert.rejects(
    vault.updateSecret(scaffolded.secret.id, { value: 'should-roll-back' }),
    /simulated disk error/,
  );
  const rolledBackRecord = vault.data.secrets.find((item) => item.id === scaffolded.secret.id);
  assert.equal(rolledBackRecord.status, 'pending');
  assert.equal(rolledBackRecord.ciphertext, undefined);
  vault._persist = originalPersist;

  // Promoting pending -> ready encrypts, clears request metadata, and allows resolve/reveal.
  const promoted = await vault.updateSecret(scaffolded.secret.id, {
    value: 'sk_test_promoted_value',
  });
  assert.equal(promoted.status, 'ready');
  assert.equal(promoted.requestedBy, undefined);
  assert.equal(promoted.requestNote, undefined);
  assert.equal(
    vault.resolveForUse('Alpha', 'PENDING_STRIPE_V2', 'https://api.stripe.com').value,
    'sk_test_promoted_value',
  );
  assert.equal(vault.revealSecretById(scaffolded.secret.id).value, 'sk_test_promoted_value');

  // Re-load from disk with fresh instance confirms everything persisted validly.
  vault.lock();
  const reloaded = await Vault.load(file);
  await reloaded.unlock({ method: 'keycode', credential: rotated.keyCode });
  assert.equal(
    reloaded.resolveForUse('Alpha', 'PENDING_STRIPE_V2', 'https://api.stripe.com').value,
    'sk_test_promoted_value',
  );
  await reloaded.flushUsage();
});

