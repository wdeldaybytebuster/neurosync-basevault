import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawn } from 'node:child_process';

const INSTALL_SH = path.join(import.meta.dirname, '..', 'install.sh');

function runInstall(env, args = []) {
  return new Promise((resolve) => {
    const child = spawn('bash', [INSTALL_SH, ...args], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (data) => {
      stdout += data;
    });
    child.stderr.on('data', (data) => {
      stderr += data;
    });
    child.on('close', (code) => resolve({ status: code, stdout, stderr }));
  });
}

async function makeHome() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'secrets-install-test-'));
}

function installEnv(home, extra = {}) {
  const env = { ...process.env };
  delete env.XDG_DATA_HOME;
  delete env.XDG_CONFIG_HOME;
  delete env.XDG_STATE_HOME;
  delete env.SECRETS_DATA_DIR;
  delete env.SECRETS_INSTALL_SKILLS;
  return { ...env, HOME: home, ...extra };
}

async function appDirFor(home) {
  return path.join(home, '.local/share/secrets-manager');
}

async function assertInstalledTree(appDir) {
  await fs.access(path.join(appDir, 'bin/secrets.mjs'));
  await fs.access(path.join(appDir, 'package.json'));
  await fs.access(path.join(appDir, 'src/mcp.mjs'));
  await fs.access(path.join(appDir, 'src/mcp-guide.mjs'));
  await fs.access(path.join(appDir, 'public/index.html'));
}

test('fresh install stages the tree, swaps it in, and links the command', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const result = await runInstall(installEnv(home));
  assert.equal(result.status, 0, result.stderr);

  const appDir = await appDirFor(home);
  await assertInstalledTree(appDir);

  const binPath = path.join(home, '.local/bin/Secrets');
  const target = await fs.readlink(binPath);
  assert.equal(target, path.join(appDir, 'bin/secrets.mjs'));

  const baseVaultPath = path.join(home, '.local/bin/BaseVault');
  const baseVaultTarget = await fs.readlink(baseVaultPath);
  assert.equal(baseVaultTarget, path.join(appDir, 'bin/secrets.mjs'));

  // No staging leftovers.
  const leftovers = (await fs.readdir(path.dirname(appDir))).filter((name) =>
    name.includes('.stage.'),
  );
  assert.deepEqual(leftovers, []);
});

test('re-install over an existing installation succeeds and leaves no old tree', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const env = installEnv(home);
  const first = await runInstall(env);
  assert.equal(first.status, 0, first.stderr);
  const appDir = await appDirFor(home);
  await assertInstalledTree(appDir);

  // Add a marker file so we can prove the swap really replaced the tree.
  await fs.writeFile(path.join(appDir, 'marker.txt'), 'old');

  const second = await runInstall(env);
  assert.equal(second.status, 0, second.stderr);
  await assertInstalledTree(appDir);
  assert.equal(
    await fs.readlink(path.join(home, '.local/bin/BaseVault')),
    path.join(appDir, 'bin/secrets.mjs'),
  );
  assert.equal(
    await fs.readlink(path.join(home, '.local/bin/Secrets')),
    path.join(appDir, 'bin/secrets.mjs'),
  );
  const entries = await fs.readdir(path.dirname(appDir));
  assert.equal(entries.filter((name) => name.includes('.old.')).length, 0);
  // The old tree was removed after the swap.
  await assert.rejects(fs.access(path.join(appDir, 'marker.txt')));
});

test('a failed swap preserves the previous installation', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const env = installEnv(home);
  const first = await runInstall(env);
  assert.equal(first.status, 0, first.stderr);
  const appDir = await appDirFor(home);

  // Create a stub mv that fails the first mv whose destination is $APP_DIR.
  const binDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-install-stub-'));
  t.after(() => fs.rm(binDir, { recursive: true, force: true }));
  const flag = path.join(binDir, 'failed');
  const stub = path.join(binDir, 'mv');
  await fs.writeFile(
    stub,
    `#!/usr/bin/env bash
if [ "$2" = "${appDir}" ] && [ ! -f "${flag}" ]; then
  touch "${flag}"
  exit 1
fi
exec /usr/bin/mv "$@"
`,
    { mode: 0o755 },
  );

  const failingEnv = { ...env, PATH: `${binDir}:${process.env.PATH}` };
  const second = await runInstall(failingEnv);
  assert.notEqual(second.status, 0);

  // The previous installation is restored.
  await assertInstalledTree(appDir);

  // No stage or old leftovers.
  const parentEntries = await fs.readdir(path.dirname(appDir));
  assert.equal(
    parentEntries.filter((name) => name.includes('.stage.') || name.includes('.old.')).length,
    0,
  );
});

test('a failed command link restores the previous installation', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const env = installEnv(home);
  const first = await runInstall(env);
  assert.equal(first.status, 0, first.stderr);
  const appDir = await appDirFor(home);
  await fs.writeFile(path.join(appDir, 'marker.txt'), 'old');

  // A stub ln fails after the tree swap but before the old tree is removed.
  const binDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-install-ln-stub-'));
  t.after(() => fs.rm(binDir, { recursive: true, force: true }));
  await fs.writeFile(path.join(binDir, 'ln'), '#!/usr/bin/env bash\nexit 1\n', { mode: 0o755 });

  const failingEnv = { ...env, PATH: `${binDir}:${process.env.PATH}` };
  const second = await runInstall(failingEnv);
  assert.notEqual(second.status, 0);

  // The old tree was moved back rather than discarded.
  await assertInstalledTree(appDir);
  assert.equal(await fs.readFile(path.join(appDir, 'marker.txt'), 'utf8'), 'old');
  const parentEntries = await fs.readdir(path.dirname(appDir));
  assert.equal(
    parentEntries.filter((name) => name.includes('.stage.') || name.includes('.old.')).length,
    0,
  );
});

test('fresh HOME installs the skill only under ~/.agents/skills without inventing client dirs', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const result = await runInstall(installEnv(home));
  assert.equal(result.status, 0, result.stderr);

  await fs.access(path.join(home, '.agents/skills/secrets-vault/SKILL.md'));
  await fs.access(
    path.join(home, '.agents/skills/secrets-vault/references/HARNESS_CONFIGS.md'),
  );
  for (const clientDir of ['.gemini', '.claude', '.qwen', '.copilot', '.codex', '.cursor']) {
    await assert.rejects(fs.access(path.join(home, clientDir)));
  }
  await assert.rejects(fs.access(path.join(home, '.config/opencode')));
});

test('existing client directories each receive the skill', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const clientDirs = ['.claude', '.gemini', '.qwen', '.copilot', '.codex', '.cursor'];
  await fs.mkdir(path.join(home, '.config/opencode'), { recursive: true });
  for (const clientDir of clientDirs) {
    await fs.mkdir(path.join(home, clientDir), { recursive: true });
  }

  const result = await runInstall(installEnv(home));
  assert.equal(result.status, 0, result.stderr);

  for (const base of [
    '.agents/skills/secrets-vault',
    '.config/opencode/skills/secrets-vault',
    ...clientDirs.map((clientDir) => `${clientDir}/skills/secrets-vault`),
  ]) {
    await fs.access(path.join(home, base, 'SKILL.md'));
    await fs.access(path.join(home, base, 'references/HARNESS_CONFIGS.md'));
    assert.ok(result.stdout.includes(path.join(home, base)), `expected output to mention ${base}`);
  }
});

test('SECRETS_INSTALL_SKILLS=0 skips skill installation across all directories', async (t) => {
  const home = await makeHome();
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const clientDirs = ['.claude', '.gemini', '.qwen', '.copilot', '.codex', '.cursor'];
  await fs.mkdir(path.join(home, '.config/opencode'), { recursive: true });
  for (const clientDir of clientDirs) {
    await fs.mkdir(path.join(home, clientDir), { recursive: true });
  }

  const result = await runInstall(installEnv(home, { SECRETS_INSTALL_SKILLS: '0' }));
  assert.equal(result.status, 0, result.stderr);

  for (const base of [
    '.agents/skills/secrets-vault',
    '.config/opencode/skills/secrets-vault',
    ...clientDirs.map((clientDir) => `${clientDir}/skills/secrets-vault`),
  ]) {
    await assert.rejects(fs.access(path.join(home, base)));
  }
});
