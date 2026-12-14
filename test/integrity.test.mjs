import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { Vault } from '../src/vault.mjs';

const SECRET_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

async function makeVault(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-integrity-test-'));
  const file = path.join(dir, 'vault.json');
  const created = await Vault.create(file, { keyCode: true });
  t.after(async () => {
    await created.vault.flushUsage();
    await fs.rm(dir, { recursive: true, force: true });
  });
  return { ...created, dir, file };
}

async function seed(vault) {
  const project = await vault.createProject('Alpha');
  await vault.createSecret({
    name: 'API_KEY',
    value: 'integrity-value',
    projectId: project.id,
    allowedOrigins: ['https://api.example.test'],
  });
  await vault.createSecret({ name: 'GLOBAL_KEY', value: 'global-value', projectId: null });
  await vault.createAgent({ name: 'seed-agent', projects: [project.id] });
  return project;
}

async function readRecord(file) {
  return JSON.parse(await fs.readFile(file, 'utf8'));
}

async function writeRecord(file, record) {
  await fs.writeFile(file, JSON.stringify(record, null, 2), { mode: 0o600 });
  await fs.chmod(file, 0o600);
}

test('a vault whose metadata MAC does not match refuses to unlock and wipes the key', async (t) => {
  const { vault, file, keyCode } = await makeVault(t);
  await seed(vault);
  vault.lock();

  const record = await readRecord(file);
  assert.equal(record.version, 2);
  assert.equal(record.meta.schemaVersion, 2);
  assert.equal(record.metaMac.alg, 'hmac-sha256');
  const pristine = JSON.stringify(record);
  record.meta.secrets[0].allowedOrigins = ['https://evil.example'];
  await writeRecord(file, record);

  // The structure is still valid, so it loads; the MAC catches the tamper.
  const loaded = await Vault.load(file);
  await assert.rejects(
    loaded.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'CORRUPT',
  );
  assert.equal(loaded.isUnlocked, false);
  await loaded.flushUsage();

  // A missing or malformed MAC record is equally fatal.
  const recordWithoutMac = await readRecord(file);
  recordWithoutMac.metaMac = { alg: 'hmac-sha256', v: 1, mac: 'AAAA' };
  await writeRecord(file, recordWithoutMac);
  const loadedAgain = await Vault.load(file);
  await assert.rejects(
    loadedAgain.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'CORRUPT',
  );
  assert.equal(loadedAgain.isUnlocked, false);
  await loadedAgain.flushUsage();

  // Tampering an agent record is caught by the same metadata MAC.
  const recordWithAgentTamper = JSON.parse(pristine);
  recordWithAgentTamper.meta.agents[0].projects = [];
  recordWithAgentTamper.meta.agents[0].name = 'renamed-agent';
  await writeRecord(file, recordWithAgentTamper);
  const loadedAgent = await Vault.load(file);
  await assert.rejects(
    loadedAgent.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'CORRUPT',
  );
  assert.equal(loadedAgent.isUnlocked, false);
  await loadedAgent.flushUsage();

  // Project metadata is authenticated too: renaming a project outside the
  // vault must not silently relabel secret scopes.
  const recordWithProjectTamper = JSON.parse(pristine);
  recordWithProjectTamper.meta.projects[0].name = 'Renamed Alpha';
  await writeRecord(file, recordWithProjectTamper);
  const loadedProject = await Vault.load(file);
  await assert.rejects(
    loadedProject.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'CORRUPT',
  );
  assert.equal(loadedProject.isUnlocked, false);
  await loadedProject.flushUsage();

  // Settings are authenticated even though v2 currently has no user-facing
  // settings, so a future field cannot be injected unnoticed.
  const recordWithSettingsTamper = JSON.parse(pristine);
  recordWithSettingsTamper.meta.settings = { injected: true };
  await writeRecord(file, recordWithSettingsTamper);
  const loadedSettings = await Vault.load(file);
  await assert.rejects(
    loadedSettings.unlock({ method: 'keycode', credential: keyCode }),
    (error) => error.code === 'CORRUPT',
  );
  assert.equal(loadedSettings.isUnlocked, false);
  await loadedSettings.flushUsage();
});

test('a GCM authentication failure wipes the key and reports the integrity event', async (t) => {
  const { vault, file, keyCode } = await makeVault(t);
  await seed(vault);
  vault.lock();

  const record = await readRecord(file);
  const secretId = record.meta.secrets[0].id;
  // Keep the metadata and its MAC intact so unlock succeeds; only the
  // ciphertext is damaged, which is exactly what GCM authentication catches.
  record.secrets[0].ciphertext = Buffer.from('tampered-ciphertext').toString('base64');
  await writeRecord(file, record);

  const loaded = await Vault.load(file);
  await loaded.unlock({ method: 'keycode', credential: keyCode });
  const events = [];
  loaded.onIntegrityFailure = (details) => events.push(details);

  assert.throws(
    () => loaded.revealSecretById(secretId),
    (error) => error.code === 'CORRUPT',
  );

  assert.equal(loaded.isUnlocked, false);
  assert.equal(events.length, 1);
  assert.equal(events[0].secretId, secretId);
  assert.equal(events[0].name, record.meta.secrets[0].name);
  assert.equal(events[0].projectId, record.meta.secrets[0].projectId);

  // The wiped key cannot be reused for another operation.
  assert.throws(
    () => loaded.revealSecretById(secretId),
    (error) => error.code === 'LOCKED',
  );
  await loaded.flushUsage();
});

test('deep load validation rejects structural corruption before any key is available', async (t) => {
  const { vault, file } = await makeVault(t);
  await seed(vault);
  const pristine = await fs.readFile(file);

  const cases = [
    ['missing ciphertext', (record) => record.secrets.pop()],
    ['missing metadata', (record) => record.meta.secrets.pop()],
    ['extra ciphertext', (record) => record.secrets.push({ ...record.secrets[0] })],
    ['duplicate metadata id', (record) => record.meta.secrets.push({ ...record.meta.secrets[0] })],
    ['bad nonce', (record) => Object.assign(record.secrets[0], { nonce: 'AAAA' })],
    ['bad tag', (record) => Object.assign(record.secrets[0], { tag: 'AAAA' })],
    ['bad secret name', (record) => Object.assign(record.meta.secrets[0], { name: 'bad name!' })],
    [
      'unknown project reference',
      (record) =>
        Object.assign(record.meta.secrets[0], { projectId: '00000000-0000-4000-8000-000000000000' }),
    ],
    ['wrong schema version', (record) => Object.assign(record.meta, { schemaVersion: 1 })],
    ['malformed agent token hash', (record) => Object.assign(record.meta.agents[0], { tokenHash: 'AAAA' })],
    ['unknown agent project', (record) => Object.assign(record.meta.agents[0], { projects: ['nope'] })],
    ['duplicate secret name in scope', (record) => Object.assign(record.meta.secrets[1], {
      name: 'API_KEY',
      projectId: record.meta.secrets[0].projectId,
    })],
  ];

  for (const [label, mutate] of cases) {
    const record = JSON.parse(pristine.toString('utf8'));
    mutate(record);
    await writeRecord(file, record);
    await assert.rejects(
      Vault.load(file),
      (error) => error.code === 'CORRUPT',
      label,
    );
  }
});

test('a v1 vault migrates non-destructively with a 0600 backup and remains readable', async (t) => {
  const { vault, dir, file, keyCode } = await makeVault(t);
  const project = await seed(vault);
  vault.lock();

  const v2 = await readRecord(file);
  const v1 = {
    version: 1,
    vaultId: v2.vaultId,
    createdAt: v2.createdAt,
    updatedAt: v2.updatedAt,
    kdf: v2.kdf,
    wrapped: v2.wrapped,
    settings: { agentLockTimeoutMs: 60000 },
    projects: v2.meta.projects,
    agents: [],
    secrets: v2.meta.secrets.map((meta) => ({
      ...meta,
      ...v2.secrets.find((ciphertext) => ciphertext.id === meta.id),
    })),
  };
  const original = `${JSON.stringify(v1, null, 2)}`;
  await writeRecord(file, v1);

  const loaded = await Vault.load(file);
  assert.equal(loaded.needsMigration, true);
  await loaded.unlock({ method: 'keycode', credential: keyCode });

  const migration = loaded.takeMigrationInfo();
  assert.ok(migration?.backupPath);
  const backupName = path.basename(migration.backupPath);
  assert.match(
    backupName,
    /^vault\.json\.v1-backup-\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
  );
  const backupStat = await fs.stat(migration.backupPath);
  assert.equal(backupStat.mode & 0o777, 0o600);
  assert.equal((await fs.readFile(migration.backupPath, 'utf8')), original);

  const migrated = await readRecord(file);
  assert.equal(migrated.version, 2);
  assert.equal(migrated.meta.schemaVersion, 2);
  assert.equal(typeof migrated.metaMac.mac, 'string');
  assert.ok(Array.isArray(migrated.meta.secrets));
  assert.ok(migrated.secrets.every((ciphertext) => !('name' in ciphertext)));

  assert.equal(
    loaded.resolveForUse('Alpha', 'API_KEY', 'https://api.example.test').value,
    'integrity-value',
  );

  // A second load is already v2 and does not create another backup.
  vault.lock();
  const reloaded = await Vault.load(file);
  assert.equal(reloaded.needsMigration, false);
  await reloaded.unlock({ method: 'keycode', credential: keyCode });
  assert.equal(reloaded.takeMigrationInfo(), null);
  const backups = (await fs.readdir(dir)).filter((name) => name.includes('.v1-backup-'));
  assert.equal(backups.length, 1);
  assert.equal(project.name, 'Alpha');
  await loaded.flushUsage();
  await reloaded.flushUsage();
});

test('collision-renamed secrets are sanitized and survive deep load validation', async (t) => {
  const { vault, file, keyCode } = await makeVault(t);
  const project = await vault.createProject('Ops / Prod!');

  await vault.createSecret({
    name: 'SHARED',
    value: 'project-value',
    projectId: project.id,
    allowedOrigins: ['https://api.example.test'],
  });
  await vault.createSecret({ name: 'SHARED', value: 'global-value', projectId: null });

  const result = await vault.deleteProject(project.id, { onCollision: 'rename' });
  assert.equal(result.movedSecrets, 1);
  assert.equal(result.renamed, 1);
  vault.lock();

  // The generated global name must satisfy SECRET_NAME_PATTERN, otherwise this
  // load would fail with CORRUPT.
  const loaded = await Vault.load(file);
  await loaded.unlock({ method: 'keycode', credential: keyCode });

  const globals = loaded.listForAgent(null).secrets;
  assert.equal(globals.length, 2);
  for (const item of globals) {
    assert.match(item.name, SECRET_NAME_PATTERN);
  }
  const renamed = globals.map((item) => item.name).find((name) => name !== 'SHARED');
  assert.ok(renamed);
  assert.equal(
    loaded.resolveForUse(null, renamed, 'https://api.example.test').value,
    'project-value',
  );

  // No duplicate name:scope pairs and the data still round-trips through v2.
  const listed = loaded.listSecrets().map((secret) => `${secret.projectId ?? 'global'}:${secret.name}`);
  assert.equal(new Set(listed).size, listed.length);
  const record = await readRecord(file);
  assert.equal(record.meta.schemaVersion, 2);
  assert.equal(record.meta.secrets.length, record.secrets.length);
  await loaded.flushUsage();
});

test('v1 lastUsedAt values are seeded into the non-authoritative usage file', async (t) => {
  const { vault, file, keyCode } = await makeVault(t);
  await seed(vault);
  vault.lock();

  const v2 = await readRecord(file);
  const stamp = '2024-01-02T03:04:05.000Z';
  const cipherById = new Map(v2.secrets.map((item) => [item.id, item]));
  const v1 = {
    version: 1,
    vaultId: v2.vaultId,
    createdAt: v2.createdAt,
    updatedAt: v2.updatedAt,
    kdf: v2.kdf,
    wrapped: v2.wrapped,
    settings: {},
    projects: v2.meta.projects,
    agents: v2.meta.agents.map((agent) => ({ ...agent, lastUsedAt: stamp })),
    secrets: v2.meta.secrets.map((meta) => {
      const ciphertext = cipherById.get(meta.id);
      return {
        ...meta,
        ...ciphertext,
        lastUsedAt: stamp,
      };
    }),
  };
  await writeRecord(file, v1);

  const loaded = await Vault.load(file);
  assert.equal(loaded.needsMigration, true);
  const agentId = v2.meta.agents[0].id;
  const secretId = v2.meta.secrets[0].id;
  assert.equal(loaded.usage.agents[agentId], stamp);
  assert.equal(loaded.usage.secrets[secretId], stamp);

  await loaded.unlock({ method: 'keycode', credential: keyCode });
  await loaded.flushUsage();
  const usage = JSON.parse(await fs.readFile(path.join(path.dirname(file), 'usage.json'), 'utf8'));
  assert.equal(usage.agents[agentId], stamp);
  assert.equal(usage.secrets[secretId], stamp);
});

test('a corrupt or wrong-version usage.json is ignored rather than fatal', async (t) => {
  const { vault, file, keyCode } = await makeVault(t);
  await seed(vault);
  vault.lock();
  // Let lock()'s fire-and-forget usage flush land before the test replaces
  // usage.json; otherwise it can race the corrupt fixture.
  await vault.flushUsage();

  const usageFile = path.join(path.dirname(file), 'usage.json');
  for (const contents of ['{not json', JSON.stringify({ version: 2, secrets: { x: 'y' } })]) {
    await fs.writeFile(usageFile, contents, { mode: 0o600 });
    const loaded = await Vault.load(file);
    assert.deepEqual(loaded.usage, {
      version: 1,
      secrets: {},
      agents: {},
      updatedAt: null,
    });
    await loaded.unlock({ method: 'keycode', credential: keyCode });
    const secret = loaded.data.secrets.find((item) => item.name === 'API_KEY');
    assert.equal(
      loaded.resolveForUse('Alpha', 'API_KEY', 'https://api.example.test').value,
      'integrity-value',
    );
    assert.ok(secret);
    await loaded.flushUsage();
  }
});
