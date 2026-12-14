import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { startDaemon } from '../src/daemon.mjs';
import { Vault } from '../src/vault.mjs';

const CLI_PATH = fileURLToPath(new URL('../bin/secrets.mjs', import.meta.url));

function runCli(args, env, { cwd } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...env },
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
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

async function makeTempDir(prefix) {
  return fs.mkdtemp(path.join(os.tmpdir(), prefix));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function isPidAliveForTest(pid) {
  try {
    process.kill(pid, 0);
  } catch (error) {
    return error?.code === 'EPERM';
  }
  if (process.platform === 'linux') {
    try {
      const stat = await fs.readFile(`/proc/${pid}/stat`, 'utf8');
      const closeParen = stat.lastIndexOf(')');
      if (closeParen !== -1) {
        const state = stat.slice(closeParen + 2).trim().split(/\s+/)[0];
        if (state === 'Z' || state === 'X' || state === 'x') return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

async function waitForDaemonFile(dataDir, timeoutMs = 5000) {
  const discoveryFile = path.join(dataDir, 'daemon.json');
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const info = JSON.parse(await fs.readFile(discoveryFile, 'utf8'));
      if (info && Number.isInteger(info.port)) return;
    } catch {
      // Not there yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error('daemon.json did not appear');
}

function cliEnv(dataDir) {
  return { SECRETS_DATA_DIR: dataDir };
}

async function createVaultFileAt(file, options = {}) {
  const created = await Vault.create(file, options);
  await created.vault.flushUsage();
  return file;
}

test('status reports exit 2 with a JSON error when the daemon is down', async () => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const result = await runCli(['status', '--json'], cliEnv(dataDir));
  assert.equal(result.status, 2);
  assert.deepEqual(JSON.parse(result.stdout), {
    ok: false,
    error: 'Secrets daemon is not running.',
  });
});

test('status exits 0 with parsed JSON when the daemon is running', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await waitForDaemonFile(dataDir);
  const result = await runCli(['status', '--json'], cliEnv(dataDir));
  assert.equal(result.status, 0);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.vaultExists, false);
  assert.equal(payload.locked, true);
});

test('status without --json prints human-readable output', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await waitForDaemonFile(dataDir);
  const result = await runCli(['status'], cliEnv(dataDir));
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Daemon: http:\/\/127\.0\.0\.1:\d+\//);
  assert.match(result.stdout, /Vault: locked/);
});

test('lock exits 0 when the daemon is running and 2 when it is down', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await waitForDaemonFile(dataDir);
  const running = await runCli(['lock'], cliEnv(dataDir));
  assert.equal(running.status, 0);
  assert.match(running.stdout, /Vault locked\./);

  const dataDir2 = await makeTempDir('secrets-cli-test-');
  const down = await runCli(['lock'], cliEnv(dataDir2));
  assert.equal(down.status, 2);
  assert.equal(down.stdout.trim(), 'Secrets daemon is not running.');
});

test('backup copies vault.json byte-for-byte with mode 0600', async () => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const outDir = await makeTempDir('secrets-cli-test-out-');
  const source = path.join(dataDir, 'vault.json');
  await fs.writeFile(source, '{"version":2}');
  const result = await runCli(['backup', '--out', outDir], cliEnv(dataDir));
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Backup written to/);

  const entries = await fs.readdir(outDir);
  assert.equal(entries.length, 1);
  const backupPath = path.join(outDir, entries[0], 'vault.json');
  const content = await fs.readFile(backupPath, 'utf8');
  assert.equal(content, '{"version":2}');
  const mode = (await fs.stat(backupPath)).mode & 0o777;
  assert.equal(mode, 0o600);
});

test('backup fails with exit 1 when vault.json is missing', async () => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const result = await runCli(['backup'], cliEnv(dataDir));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /No vault\.json found/);
});

test('restore refuses with exit 3 while the daemon is running', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await waitForDaemonFile(dataDir);

  const sourceDir = await makeTempDir('secrets-cli-test-src-');
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'restore source passphrase',
  });

  const result = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(result.status, 3);
  assert.match(result.stderr, /The daemon is running/);
});

test('restore validates the file and replaces the live vault when stopped', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  const sourceDir = await makeTempDir('secrets-cli-test-src-');
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'restore source passphrase',
  });

  // Live vault at the data dir.
  await createVaultFileAt(path.join(dataDir, 'vault.json'), {
    passphrase: 'live passphrase value here',
  });

  // A corrupt file must be rejected without touching the live vault.
  const corrupt = path.join(sourceDir, 'corrupt.json');
  await fs.writeFile(corrupt, 'not json');

  const bad = await runCli(['restore', corrupt], cliEnv(dataDir));
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /Invalid vault file/);

  const result = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Restored/);

  const restored = JSON.parse(await fs.readFile(path.join(dataDir, 'vault.json'), 'utf8'));
  assert.equal(restored.version, 2);
  // The safety backup of the previous live vault was created with strict mode.
  const backupPath = path.join(dataDir, 'vault.json.pre-restore');
  const backup = JSON.parse(await fs.readFile(backupPath, 'utf8'));
  assert.equal(backup.version, 2);
  assert.equal((await fs.stat(backupPath)).mode & 0o777, 0o600);
});

test('restore creates the state directory on a fresh machine', async (t) => {
  const root = await makeTempDir('secrets-cli-test-fresh-');
  t.after(async () => {
    await fs.rm(root, { recursive: true, force: true });
  });
  const dataDir = path.join(root, 'missing-state');
  const sourceDir = await makeTempDir('secrets-cli-test-src-');
  t.after(async () => {
    await fs.rm(sourceDir, { recursive: true, force: true });
  });
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'fresh restore passphrase',
  });

  // --force is accepted for non-interactive callers and changes nothing.
  const result = await runCli(['restore', source, '--force'], cliEnv(dataDir));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Restored/);

  const restored = JSON.parse(await fs.readFile(path.join(dataDir, 'vault.json'), 'utf8'));
  assert.equal(restored.version, 2);
  assert.equal((await fs.stat(path.join(dataDir, 'vault.json'))).mode & 0o777, 0o600);
  // There was no live vault to back up.
  await assert.rejects(fs.access(path.join(dataDir, 'vault.json.pre-restore')));
});

test('restore refuses a live daemon.lock even when discovery is absent', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-lock-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await fs.writeFile(
    path.join(dataDir, 'daemon.lock'),
    JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }),
    { mode: 0o600 },
  );

  const sourceDir = await makeTempDir('secrets-cli-test-src-');
  t.after(async () => {
    await fs.rm(sourceDir, { recursive: true, force: true });
  });
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'locked restore passphrase',
  });

  const result = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(result.status, 3);
  assert.match(result.stderr, /The daemon is running/);
});

test('restore ignores a stale daemon.lock with a dead pid', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-stale-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  await fs.writeFile(
    path.join(dataDir, 'daemon.lock'),
    JSON.stringify({ pid: 999999, startedAt: new Date().toISOString() }),
    { mode: 0o600 },
  );

  const sourceDir = await makeTempDir('secrets-cli-test-src-');
  t.after(async () => {
    await fs.rm(sourceDir, { recursive: true, force: true });
  });
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'stale lock restore passphrase',
  });

  const result = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(result.status, 0, result.stderr);
});

test('ui exits 2 when the daemon is down', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-ui-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  const result = await runCli(['ui'], cliEnv(dataDir));
  assert.equal(result.status, 2);
});

test('the CLI, package, and daemon agree on version 3.1.0', async (t) => {
  const pkg = JSON.parse(
    await fs.readFile(path.join(import.meta.dirname, '..', 'package.json'), 'utf8'),
  );
  assert.equal(pkg.version, '3.1.0');

  const version = await runCli(['version']);
  assert.equal(version.status, 0);
  assert.match(version.stdout, /3\.1\.0/);

  const dataDir = await makeTempDir('secrets-cli-test-version-');
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  const response = await fetch(`${daemon.url}/api/session`);
  const session = await response.json();
  assert.equal(session.version, '3.1.0');

  const statusResult = await runCli(['status', '--json'], cliEnv(dataDir));
  assert.equal(statusResult.status, 0, statusResult.stderr);
  const status = JSON.parse(statusResult.stdout);
  assert.equal(status.version, '3.1.0');
  assert.equal(status.host, '127.0.0.1');
});

test('starting the daemon rotates daemon.log at the 5 MiB cap', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-test-log-');
  let daemonPid = null;
  t.after(async () => {
    if (daemonPid) {
      try {
        process.kill(daemonPid, 'SIGTERM');
      } catch {
        // Already gone.
      }
      for (let attempt = 0; attempt < 50; attempt += 1) {
        try {
          process.kill(daemonPid, 0);
        } catch {
          break;
        }
        await sleep(50);
      }
    }
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  const logPath = path.join(dataDir, 'daemon.log');
  const oversized = 'x'.repeat(5 * 1024 * 1024 + 1);
  await fs.writeFile(logPath, oversized, { mode: 0o600 });

  const result = await runCli([], {
    ...cliEnv(dataDir),
    DISPLAY: '',
    WAYLAND_DISPLAY: '',
  });
  assert.equal(result.status, 0, result.stderr);
  const archived = await fs.readFile(`${logPath}.1`, 'utf8');
  assert.equal(archived.length, oversized.length);
  const current = await fs.readFile(logPath, 'utf8');
  assert.ok(current.length < oversized.length);

  await waitForDaemonFile(dataDir);
  const discovery = JSON.parse(await fs.readFile(path.join(dataDir, 'daemon.json'), 'utf8'));
  daemonPid = discovery.pid;
});

test('help and version print usage and exit 0', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const help = await runCli(['--help'], ctx.env);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /secrets backup/);
  assert.match(help.stdout, /secrets restore/);
  assert.match(help.stdout, /antigravity \(agy\)/);
  assert.match(help.stdout, /secrets stop/);
  assert.match(help.stdout, /secrets doctor/);
  assert.match(help.stdout, /secrets audit/);
  assert.match(help.stdout, /--no-browser/);
  assert.match(help.stdout, /no-op compatibility flag/);

  const version = await runCli(['version'], ctx.env);
  assert.equal(version.status, 0);
  assert.match(version.stdout, /3\.1\.0/);
});

test('stop exits 0 when the daemon is already stopped', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-stop-idle-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  const result = await runCli(['stop'], cliEnv(dataDir));
  assert.equal(result.status, 0);
  assert.match(result.stdout, /not running/);
});

test('stop locks and terminates a running daemon', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-stop-run-');
  let pid = null;
  t.after(async () => {
    if (pid) {
      try {
        process.kill(pid, 'SIGKILL');
      } catch {
        // Already gone.
      }
    }
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  const started = await runCli([], {
    ...cliEnv(dataDir),
    DISPLAY: '',
    WAYLAND_DISPLAY: '',
  });
  assert.equal(started.status, 0, started.stderr);
  await waitForDaemonFile(dataDir);
  const discovery = JSON.parse(
    await fs.readFile(path.join(dataDir, 'daemon.json'), 'utf8'),
  );
  pid = discovery.pid;
  assert.ok(Number.isInteger(pid) && pid > 0);

  const result = await runCli(['stop'], cliEnv(dataDir));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /stopped/);
  await assert.rejects(fs.access(path.join(dataDir, 'daemon.json')));
  await assert.rejects(fs.access(path.join(dataDir, 'daemon.lock')));

  let alive = true;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (!(await isPidAliveForTest(pid))) {
      alive = false;
      break;
    }
    await sleep(50);
  }
  assert.equal(alive, false);
  pid = null;
});

async function makeDoctorHome() {
  const root = await makeTempDir('secrets-cli-doctor-');
  const home = path.join(root, 'home');
  const bin = path.join(home, '.local', 'bin');
  await fs.mkdir(bin, { recursive: true });
  await fs.symlink(CLI_PATH, path.join(bin, 'BaseVault'));
  await fs.symlink(CLI_PATH, path.join(bin, 'Secrets'));
  return {
    root,
    home,
    env: {
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, '.config'),
      XDG_STATE_HOME: path.join(home, '.local', 'state'),
      SECRETS_DATA_DIR: path.join(home, '.local', 'state', 'secrets-manager'),
    },
  };
}

test('doctor --json reports a healthy install and a stopped daemon', async (t) => {
  const ctx = await makeDoctorHome();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const dataDir = ctx.env.SECRETS_DATA_DIR;
  await fs.mkdir(dataDir, { recursive: true });
  await fs.chmod(dataDir, 0o700);
  await fs.writeFile(path.join(dataDir, 'vault.json'), '{}', { mode: 0o600 });
  await fs.chmod(path.join(dataDir, 'vault.json'), 0o600);

  const result = await runCli(['doctor', '--json'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.node.ok, true);
  assert.equal(report.install.ok, true);
  assert.equal(report.state.mode, '0700');
  assert.deepEqual(report.state.issues, []);
  assert.ok(
    report.state.files.some((file) => file.name === 'vault.json' && file.mode === '0600'),
  );
  assert.equal(report.daemon.running, false);
  assert.ok(report.skills.some((skill) => skill.id === 'agents'));
  assert.ok(report.harnesses.length >= 10);
  assert.ok(!result.stdout.includes(`${'to'}${'ken'}:`), 'doctor output must not include tokens');
});

test('doctor exits 1 when the commands are not installed', async (t) => {
  const root = await makeTempDir('secrets-cli-doctor-missing-');
  t.after(async () => fs.rm(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  await fs.mkdir(home, { recursive: true });
  const result = await runCli(['doctor', '--json'], {
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    SECRETS_DATA_DIR: path.join(home, 'state'),
  });
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.install.ok, false);
  assert.match(report.install.issues.join('\n'), /not installed/);
});

test('doctor flags state files that other users can read', async (t) => {
  const ctx = await makeDoctorHome();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const dataDir = ctx.env.SECRETS_DATA_DIR;
  await fs.mkdir(dataDir, { recursive: true });
  await fs.chmod(dataDir, 0o700);
  const usage = path.join(dataDir, 'usage.json');
  await fs.writeFile(usage, '{}', { mode: 0o644 });
  await fs.chmod(usage, 0o644);

  const result = await runCli(['doctor', '--json'], ctx.env);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.state.ok, false);
  assert.equal(report.state.files.find((file) => file.name === 'usage.json').ok, false);
});

test('doctor reports a running daemon and its version', async (t) => {
  const ctx = await makeDoctorHome();
  const dataDir = ctx.env.SECRETS_DATA_DIR;
  await fs.mkdir(dataDir, { recursive: true });
  const daemon = await startDaemon({ dataDir });
  t.after(async () => {
    await daemon.close();
    await fs.rm(ctx.root, { recursive: true, force: true });
  });
  await waitForDaemonFile(dataDir);

  const result = await runCli(['doctor', '--json'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.daemon.running, true);
  assert.equal(report.daemon.version, '3.1.0');
});

function auditLine(ts, event, extra = {}) {
  return `${JSON.stringify({ ts, event, ...extra })}\n`;
}

test('audit prints newest-first events and honors --limit', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-audit-');
  t.after(async () => fs.rm(dataDir, { recursive: true, force: true }));
  const lines =
    auditLine('2026-12-14T00:00:01.000Z', 'vault_unlock', { method: 'passphrase' }) +
    auditLine('2026-12-14T00:00:02.000Z', 'secret_create', { name: 'API_KEY' }) +
    auditLine('2026-12-14T00:00:03.000Z', 'mcp_use', { name: 'API_KEY', status: 200 });
  await fs.writeFile(path.join(dataDir, 'audit.log'), lines, { mode: 0o600 });

  const all = await runCli(['audit', '--json'], cliEnv(dataDir));
  assert.equal(all.status, 0, all.stderr);
  const events = JSON.parse(all.stdout).events;
  assert.equal(events.length, 3);
  assert.deepEqual(
    events.map((event) => event.event),
    ['mcp_use', 'secret_create', 'vault_unlock'],
  );

  const limited = await runCli(['audit', '--limit', '2', '--json'], cliEnv(dataDir));
  assert.equal(limited.status, 0, limited.stderr);
  assert.deepEqual(
    JSON.parse(limited.stdout).events.map((event) => event.event),
    ['mcp_use', 'secret_create'],
  );

  const human = await runCli(['audit', '--limit', '1'], cliEnv(dataDir));
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /mcp_use/);
  assert.doesNotMatch(human.stdout, /vault_unlock/);
});

test('audit falls back to audit.log.1 for older events', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-audit-rot-');
  t.after(async () => fs.rm(dataDir, { recursive: true, force: true }));
  await fs.writeFile(
    path.join(dataDir, 'audit.log.1'),
    auditLine('2026-12-14T00:00:01.000Z', 'agent_create', { agent: 'build-bot' }),
    { mode: 0o600 },
  );
  await fs.writeFile(
    path.join(dataDir, 'audit.log'),
    auditLine('2026-12-14T00:00:02.000Z', 'vault_lock', { reason: 'manual' }),
    { mode: 0o600 },
  );

  const result = await runCli(['audit', '--limit', '5', '--json'], cliEnv(dataDir));
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(
    JSON.parse(result.stdout).events.map((event) => event.event),
    ['vault_lock', 'agent_create'],
  );
});

test('audit exits 0 with an empty list when no log exists', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-audit-empty-');
  t.after(async () => fs.rm(dataDir, { recursive: true, force: true }));

  const json = await runCli(['audit', '--json'], cliEnv(dataDir));
  assert.equal(json.status, 0);
  assert.deepEqual(JSON.parse(json.stdout), { events: [] });

  const human = await runCli(['audit'], cliEnv(dataDir));
  assert.equal(human.status, 0);
  assert.match(human.stdout, /No audit events yet/);
});

test('audit rejects a limit outside 1 to 100', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-audit-bad-');
  t.after(async () => fs.rm(dataDir, { recursive: true, force: true }));
  for (const value of ['0', '101', 'abc']) {
    const result = await runCli(['audit', '--limit', value], cliEnv(dataDir));
    assert.equal(result.status, 1, `limit ${value} must fail`);
    assert.match(result.stderr, /1 to 100/);
  }
});

test('--no-browser starts the daemon and prints the URL only', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-nobrowser-');
  let pid = null;
  t.after(async () => {
    if (pid) {
      try {
        process.kill(pid, 'SIGKILL');
      } catch {
        // Already gone.
      }
    }
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  const result = await runCli(['--no-browser'], cliEnv(dataDir));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Secrets UI: http:\/\/127\.0\.0\.1:\d+\//);
  assert.doesNotMatch(result.stdout, /Chromium-based browser/);

  await waitForDaemonFile(dataDir);
  const discovery = JSON.parse(
    await fs.readFile(path.join(dataDir, 'daemon.json'), 'utf8'),
  );
  pid = discovery.pid;
  const stopped = await runCli(['stop'], cliEnv(dataDir));
  assert.equal(stopped.status, 0, stopped.stderr);
  pid = null;
});

test('connect freebuff writes mcpServers to ~/.agents/mcp.json', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const result = await runCli(
    ['connect', 'freebuff', '--token', 'sva_freebuff', '--no-verify'],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  const file = path.join(ctx.home, '.agents', 'mcp.json');
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.command, process.execPath);
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_freebuff');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);

  const projectDir = path.join(ctx.root, 'project');
  await fs.mkdir(projectDir, { recursive: true });
  const project = await runCli(
    ['connect', 'freebuff', '--scope', 'project', '--token', 'sva_freebuff_p', '--no-verify'],
    ctx.env,
    { cwd: projectDir },
  );
  assert.equal(project.status, 0, project.stderr);
  const projectDoc = JSON.parse(
    await fs.readFile(path.join(projectDir, '.agents', 'mcp.json'), 'utf8'),
  );
  assert.equal(projectDoc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_freebuff_p');
});

test('connect qwen merges ~/.qwen/settings.json and keeps other keys', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.qwen', 'settings.json');
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(
    file,
    JSON.stringify({ theme: 'dark', mcpServers: { other: { command: 'other' } } }),
    { mode: 0o644 },
  );

  const result = await runCli(
    ['connect', 'qwen', '--token', 'sva_qwen', '--no-verify'],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.theme, 'dark');
  assert.deepEqual(doc.mcpServers.other, { command: 'other' });
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_qwen');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test('connect vscode and its copilot alias write stdio config to ~/.copilot', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const result = await runCli(
    ['connect', 'vscode', '--token', 'sva_vscode', '--no-verify'],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  const file = path.join(ctx.home, '.copilot', 'mcp-config.json');
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.type, 'stdio');
  assert.equal(doc.mcpServers.secrets.command, process.execPath);
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_vscode');

  const alias = await runCli(
    ['connect', 'copilot', '--token', 'sva_copilot', '--no-verify'],
    ctx.env,
  );
  assert.equal(alias.status, 0, alias.stderr);
  const after = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(after.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_copilot');
});

test('connect vscode honors COPILOT_HOME', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const copilotHome = path.join(ctx.root, 'copilot-home');
  const result = await runCli(
    ['connect', 'vscode', '--token', 'sva_copilot_home', '--no-verify'],
    { ...ctx.env, COPILOT_HOME: copilotHome },
  );
  assert.equal(result.status, 0, result.stderr);
  const file = path.join(copilotHome, 'mcp-config.json');
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_copilot_home');
});

test('connect zed writes context_servers and refuses JSONC settings', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.config', 'zed', 'settings.json');

  const first = await runCli(['connect', 'zed', '--token', 'sva_zed', '--no-verify'], ctx.env);
  assert.equal(first.status, 0, first.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.context_servers.secrets.command, process.execPath);
  assert.equal(doc.context_servers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_zed');
  assert.equal(doc.mcpServers, undefined);
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);

  const jsonc = '{\n  // keep this comment\n  "theme": "One Dark"\n}\n';
  await fs.writeFile(file, jsonc, { mode: 0o600 });
  const refused = await runCli(
    ['connect', 'zed', '--token', 'sva_zed_two', '--no-verify'],
    ctx.env,
  );
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /JSONC/);
  assert.match(refused.stderr, /--print/);
  assert.equal(await fs.readFile(file, 'utf8'), jsonc);
});

test('connect zed --print --with-token emits a context_servers snippet', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const printed = await runCli(
    ['connect', 'zed', '--print', '--with-token', '--token', 'sva_zed_print'],
    ctx.env,
  );
  assert.equal(printed.status, 0, printed.stderr);
  const doc = JSON.parse(printed.stdout);
  assert.equal(doc.context_servers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_zed_print');
  assert.equal(doc.mcpServers, undefined);
});

async function makeHarnessEnv(opencodeVersion = '2.5.1') {
  const root = await makeTempDir('secrets-connect-test-');
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  await fs.mkdir(home, { recursive: true });
  await fs.mkdir(bin, { recursive: true });
  if (opencodeVersion) {
    const fake = path.join(bin, 'opencode');
    await fs.writeFile(fake, `#!/bin/sh\necho ${opencodeVersion}\n`, { mode: 0o755 });
  }
  return {
    root,
    home,
    env: {
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, '.config'),
      XDG_STATE_HOME: path.join(home, '.local', 'state'),
      SECRETS_DATA_DIR: path.join(home, '.local', 'state', 'secrets-manager'),
      SECRETS_AGENT_TOKEN: '',
      PATH: `${bin}:${process.env.PATH}`,
    },
  };
}

test('connect opencode v2 preserves other servers and never prints the token', async (t) => {
  const ctx = await makeHarnessEnv('2.5.1');
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.config', 'opencode', 'opencode.json');
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(
    file,
    JSON.stringify(
      {
        model: 'demo',
        mcp: {
          gitnexus: { type: 'local', command: ['gitnexus', 'mcp'] },
          servers: { other: { type: 'local', command: ['other', 'mcp'] } },
        },
      },
      null,
      2,
    ),
  );

  const token = 'sva_connect_test_token';
  const result = await runCli(
    ['connect', 'opencode', '--token', token, '--no-verify'],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes(token));
  assert.ok(!result.stderr.includes(token));

  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.model, 'demo');
  assert.deepEqual(doc.mcp.gitnexus, { type: 'local', command: ['gitnexus', 'mcp'] });
  assert.deepEqual(doc.mcp.servers.other, { type: 'local', command: ['other', 'mcp'] });
  const entry = doc.mcp.servers.secrets;
  assert.equal(entry.type, 'local');
  assert.equal(entry.enabled, true);
  assert.deepEqual(entry.command, [process.execPath, path.join(process.cwd(), 'src', 'mcp.mjs')]);
  assert.equal(entry.environment.SECRETS_AGENT_TOKEN, token);

  const mode = (await fs.stat(file)).mode & 0o777;
  assert.equal(mode, 0o600);
  const backups = (await fs.readdir(path.dirname(file))).filter((name) => name.includes('.bak-'));
  assert.equal(backups.length, 1);
  assert.equal((await fs.stat(path.join(path.dirname(file), backups[0]))).mode & 0o777, 0o600);
});

test('connect opencode v1 writes the legacy mcp entry', async (t) => {
  const ctx = await makeHarnessEnv('1.12.0');
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.config', 'opencode', 'opencode.json');
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, JSON.stringify({ mcp: { other: { type: 'local', command: ['x'] } } }));

  const result = await runCli(
    ['connect', 'opencode', '--token', 'sva_v1_token', '--no-verify'],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.ok(doc.mcp.other);
  assert.equal(doc.mcp.secrets.type, 'local');
  assert.equal(doc.mcp.secrets.environment.SECRETS_AGENT_TOKEN, 'sva_v1_token');
  assert.equal(doc.mcp.servers, undefined);
});

test('connect claude merges mcpServers and preserves unrelated top-level data', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.claude.json');
  await fs.writeFile(
    file,
    JSON.stringify({ numStartups: 7, mcpServers: { other: { command: 'other' } } }),
    { mode: 0o644 },
  );

  const result = await runCli(['connect', 'claude', '--token', 'sva_claude', '--no-verify'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.numStartups, 7);
  assert.deepEqual(doc.mcpServers.other, { command: 'other' });
  assert.equal(doc.mcpServers.secrets.type, 'stdio');
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_claude');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test('connect cursor creates a 0600 user config', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const result = await runCli(['connect', 'cursor', '--token', 'sva_cursor', '--no-verify'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  const file = path.join(ctx.home, '.cursor', 'mcp.json');
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.command, process.execPath);
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_cursor');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test('connect codex replaces only the secrets table and is idempotent', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.codex', 'config.toml');
  await fs.mkdir(path.dirname(file), { recursive: true });
  const original = `model = "demo"

[mcp_servers.other]
command = "node"

[profiles.fast]
model = "fast"
`;
  await fs.writeFile(file, original);

  const first = await runCli(['connect', 'codex', '--token', 'sva_codex', '--no-verify'], ctx.env);
  assert.equal(first.status, 0, first.stderr);
  const once = await fs.readFile(file, 'utf8');
  assert.match(once, /\[mcp_servers\.secrets\]/);
  assert.match(once, /SECRETS_AGENT_TOKEN = "sva_codex"/);
  assert.match(once, /\[mcp_servers\.other\]/);
  assert.match(once, /\[profiles\.fast\]/);
  assert.equal((once.match(/\[mcp_servers\.secrets\]/g) || []).length, 1);
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);

  const second = await runCli(['connect', 'codex', '--token', 'sva_codex', '--no-verify'], ctx.env);
  assert.equal(second.status, 0, second.stderr);
  assert.equal(await fs.readFile(file, 'utf8'), once);
});

test('connect --print --with-token emits JSON, TOML, and YAML without touching files', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const before = await fs.readdir(ctx.home);

  const json = await runCli(
    ['connect', 'generic', '--print', '--with-token', '--token', 'sva_print'],
    ctx.env,
  );
  assert.equal(json.status, 0, json.stderr);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_print');

  const toml = await runCli(
    ['connect', 'generic', '--print', '--with-token', '--format', 'toml', '--token', 'sva_print'],
    ctx.env,
  );
  assert.equal(toml.status, 0, toml.stderr);
  assert.match(toml.stdout, /\[mcp_servers\.secrets\]/);

  const yaml = await runCli(
    ['connect', 'generic', '--print', '--with-token', '--format', 'yaml', '--token', 'sva_print'],
    ctx.env,
  );
  assert.equal(yaml.status, 0, yaml.stderr);
  assert.match(yaml.stdout, /mcpServers:/);
  assert.deepEqual(await fs.readdir(ctx.home), before);
});

test('connect reads SECRETS_AGENT_TOKEN and --token-file', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const fromEnv = await runCli(['connect', 'cursor', '--no-verify'], {
    ...ctx.env,
    SECRETS_AGENT_TOKEN: 'sva_from_env',
  });
  assert.equal(fromEnv.status, 0, fromEnv.stderr);
  let doc = JSON.parse(await fs.readFile(path.join(ctx.home, '.cursor', 'mcp.json'), 'utf8'));
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_from_env');

  const tokenFile = path.join(ctx.root, 'token.txt');
  await fs.writeFile(tokenFile, 'sva_from_file\n', { mode: 0o600 });
  const fromFile = await runCli(
    ['connect', 'cursor', '--token-file', tokenFile, '--no-verify'],
    ctx.env,
  );
  assert.equal(fromFile.status, 0, fromFile.stderr);
  doc = JSON.parse(await fs.readFile(path.join(ctx.home, '.cursor', 'mcp.json'), 'utf8'));
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_from_file');
});

test('connect fails safely without a token and for a project-only scope', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const missing = await runCli(['connect', 'cursor', '--no-verify'], ctx.env);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /agent token is required/i);
  await assert.rejects(fs.stat(path.join(ctx.home, '.cursor', 'mcp.json')), /ENOENT/);

  const scope = await runCli(
    ['connect', 'windsurf', '--scope', 'project', '--token', 'sva_x', '--no-verify'],
    ctx.env,
  );
  assert.equal(scope.status, 1);
  assert.match(scope.stderr, /no project-level configuration/i);
});

test('connect verifies the MCP handshake by default', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const result = await runCli(['connect', 'cursor', '--token', 'sva_verify'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Verified: MCP handshake and tools\/list succeeded/);
});

test('connect --list and --help describe the supported harnesses', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const list = await runCli(['connect', '--list'], ctx.env);
  assert.equal(list.status, 0);
  for (const name of [
    'opencode',
    'claude',
    'cursor',
    'antigravity',
    'agy',
    'windsurf',
    'cline',
    'roo',
    'codex',
    'freebuff',
    'qwen',
    'vscode',
    'copilot',
    'zed',
    'generic',
  ]) {
    assert.match(list.stdout, new RegExp(name));
  }
  const help = await runCli(['connect', '--help'], ctx.env);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Secrets connect/);
  assert.match(help.stdout, /agy -> antigravity/);
});

test('connect --print --with-token works without an installed extension and never writes JSONC', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const cline = await runCli(
    ['connect', 'cline', '--print', '--with-token', '--token', 'sva_print_cline'],
    ctx.env,
  );
  assert.equal(cline.status, 0, cline.stderr);
  assert.equal(JSON.parse(cline.stdout).mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_print_cline');

  const jsonc = path.join(ctx.home, '.config', 'opencode', 'opencode.jsonc');
  await fs.mkdir(path.dirname(jsonc), { recursive: true });
  await fs.writeFile(jsonc, '{\n  // keep this comment\n  "mcp": {}\n}\n');
  const opencode = await runCli(
    ['connect', 'opencode', '--print', '--with-token', '--token', 'sva_print_opencode'],
    ctx.env,
  );
  assert.equal(opencode.status, 0, opencode.stderr);
  assert.match(opencode.stdout, /"servers"/);
  assert.match(await fs.readFile(jsonc, 'utf8'), /keep this comment/);
});

test('connect accepts --flag=value syntax and honors --path for project scope', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.root, 'project', '.mcp.json');
  const result = await runCli(
    [
      'connect',
      'claude',
      '--scope=project',
      `--path=${file}`,
      '--token=sva_equals',
      '--no-verify',
    ],
    ctx.env,
  );
  assert.equal(result.status, 0, result.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_equals');
});

test('connect cursor preserves unrelated servers and keys', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.cursor', 'mcp.json');
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(
    file,
    JSON.stringify({ theme: 'dark', mcpServers: { other: { command: 'other', args: ['x'] } } }),
    { mode: 0o644 },
  );

  const result = await runCli(['connect', 'cursor', '--token', 'sva_cursor_merge', '--no-verify'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.theme, 'dark');
  assert.deepEqual(doc.mcpServers.other, { command: 'other', args: ['x'] });
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_cursor_merge');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test('connect antigravity merges user config with 0600, backup, and token secrecy', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const file = path.join(ctx.home, '.gemini', 'config', 'mcp_config.json');
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(
    file,
    JSON.stringify({ customKey: true, mcpServers: { existing: { command: 'node', args: ['a'] } } }),
    { mode: 0o644 },
  );

  const token = 'sva_antigravity_user_token';
  const result = await runCli(['connect', 'antigravity', '--token', token, '--no-verify'], ctx.env);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes(token));
  assert.ok(!result.stderr.includes(token));

  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.customKey, true);
  assert.deepEqual(doc.mcpServers.existing, { command: 'node', args: ['a'] });
  assert.equal(doc.mcpServers.secrets.command, process.execPath);
  assert.deepEqual(doc.mcpServers.secrets.args, [path.join(process.cwd(), 'src', 'mcp.mjs')]);
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, token);
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);

  const backups = (await fs.readdir(path.dirname(file))).filter((name) => name.includes('.bak-'));
  assert.equal(backups.length, 1);
  assert.equal((await fs.stat(path.join(path.dirname(file), backups[0]))).mode & 0o777, 0o600);
});

test('connect agy uses legacy mcp_config.json only when config/mcp_config.json is absent', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const legacyFile = path.join(ctx.home, '.gemini', 'antigravity', 'mcp_config.json');
  await fs.mkdir(path.dirname(legacyFile), { recursive: true });
  await fs.writeFile(legacyFile, JSON.stringify({ mcpServers: { old: { command: 'old' } } }));

  const legacyRes = await runCli(['connect', 'agy', '--token', 'sva_agy_legacy', '--no-verify'], ctx.env);
  assert.equal(legacyRes.status, 0, legacyRes.stderr);
  const legacyDoc = JSON.parse(await fs.readFile(legacyFile, 'utf8'));
  assert.deepEqual(legacyDoc.mcpServers.old, { command: 'old' });
  assert.equal(legacyDoc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_agy_legacy');

  // Once ~/.gemini/config/mcp_config.json exists, it takes precedence.
  const modernFile = path.join(ctx.home, '.gemini', 'config', 'mcp_config.json');
  await fs.mkdir(path.dirname(modernFile), { recursive: true });
  await fs.writeFile(modernFile, JSON.stringify({ mcpServers: {} }));

  const modernRes = await runCli(['connect', 'agy', '--token', 'sva_agy_modern', '--no-verify'], ctx.env);
  assert.equal(modernRes.status, 0, modernRes.stderr);
  const modernDoc = JSON.parse(await fs.readFile(modernFile, 'utf8'));
  assert.equal(modernDoc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_agy_modern');
  const legacyAfter = JSON.parse(await fs.readFile(legacyFile, 'utf8'));
  assert.equal(legacyAfter.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_agy_legacy');
});

test('connect agy --scope project writes ./.agents/mcp_config.json with 0600 and verifies MCP handshake', async (t) => {
  const ctx = await makeHarnessEnv();
  const projectDir = path.join(ctx.root, 'project');
  await fs.mkdir(projectDir, { recursive: true });
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const result = await runCli(
    ['connect', 'agy', '--scope', 'project', '--token', 'sva_agy_project'],
    ctx.env,
    { cwd: projectDir },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Verified: MCP handshake and tools\/list succeeded\./);
  const file = path.join(projectDir, '.agents', 'mcp_config.json');
  const doc = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.equal(doc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_agy_project');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test('connect generic supports --path for JSON and TOML and rejects bare invocation', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const bare = await runCli(['connect', 'generic', '--token', 'sva_x', '--no-verify'], ctx.env);
  assert.equal(bare.status, 1);
  assert.match(bare.stderr, /--print.*--path/);

  const jsonFile = path.join(ctx.root, 'custom.json');
  await fs.writeFile(jsonFile, JSON.stringify({ mcpServers: { other: { command: 'x' } } }));
  const jsonRes = await runCli(
    ['connect', 'generic', '--path', jsonFile, '--token', 'sva_gen_json', '--no-verify'],
    ctx.env,
  );
  assert.equal(jsonRes.status, 0, jsonRes.stderr);
  const jsonDoc = JSON.parse(await fs.readFile(jsonFile, 'utf8'));
  assert.deepEqual(jsonDoc.mcpServers.other, { command: 'x' });
  assert.equal(jsonDoc.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, 'sva_gen_json');
  assert.equal((await fs.stat(jsonFile)).mode & 0o777, 0o600);

  const tomlFile = path.join(ctx.root, 'custom.toml');
  await fs.writeFile(tomlFile, '[mcp_servers.other]\ncommand = "node"\n');
  const tomlRes = await runCli(
    ['connect', 'generic', '--path', tomlFile, '--token', 'sva_gen_toml', '--no-verify'],
    ctx.env,
  );
  assert.equal(tomlRes.status, 0, tomlRes.stderr);
  const tomlDoc = await fs.readFile(tomlFile, 'utf8');
  assert.match(tomlDoc, /\[mcp_servers\.other\]/);
  assert.match(tomlDoc, /SECRETS_AGENT_TOKEN = "sva_gen_toml"/);
  assert.equal((await fs.stat(tomlFile)).mode & 0o777, 0o600);
});

test('R1: stop verifies daemon identity, refuses unrelated PIDs, and prefers healthy discovery PID', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-r1-');
  const sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], {
    stdio: 'ignore',
  });
  let daemon = null;
  t.after(async () => {
    try {
      sleeper.kill('SIGKILL');
    } catch {
      // Already exited.
    }
    if (daemon) await daemon.close().catch(() => {});
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  // Case 1: unrelated live PID in daemon.lock with no healthy daemon must NOT be killed or unlinked.
  const lockFile = path.join(dataDir, 'daemon.lock');
  await fs.writeFile(
    lockFile,
    JSON.stringify({ pid: sleeper.pid, startedAt: new Date().toISOString() }),
    { mode: 0o600 },
  );

  const refused = await runCli(['stop'], cliEnv(dataDir));
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /does not belong to a Secrets daemon/i);
  assert.doesNotThrow(() => process.kill(sleeper.pid, 0));
  await fs.access(lockFile);

  // Case 2: healthy daemon discovery PID is preferred over a mismatched daemon.lock PID.
  await fs.rm(lockFile, { force: true });
  daemon = await startDaemon({ dataDir });
  // Overwrite daemon.lock with the unrelated sleeper PID while daemon.json stays healthy?
  // Note: startDaemon runs inside this test process so its cmdline is node --test, not daemon-main.mjs.
  // Spawn a real daemon-main.mjs child via the CLI instead!
  await daemon.close();
  daemon = null;

  const started = await runCli(['--no-browser'], cliEnv(dataDir));
  assert.equal(started.status, 0, started.stderr);
  await waitForDaemonFile(dataDir);
  const discovery = JSON.parse(await fs.readFile(path.join(dataDir, 'daemon.json'), 'utf8'));
  const realDaemonPid = discovery.pid;
  t.after(() => {
    try {
      process.kill(realDaemonPid, 'SIGKILL');
    } catch {
      // Already stopped.
    }
  });

  // Corrupt daemon.lock to point at sleeper.pid while daemon.json has realDaemonPid.
  await fs.writeFile(
    lockFile,
    JSON.stringify({ pid: sleeper.pid, startedAt: new Date().toISOString() }),
    { mode: 0o600 },
  );
  const stopped = await runCli(['stop'], cliEnv(dataDir));
  assert.equal(stopped.status, 0, stopped.stderr);
  assert.match(stopped.stdout, /stopped/i);
  assert.doesNotThrow(() => process.kill(sleeper.pid, 0));
  await assert.rejects(fs.access(path.join(dataDir, 'daemon.json')));
  await fs.access(lockFile);

  // Confirm realDaemonPid actually exited.
  let dead = false;
  for (let i = 0; i < 40; i += 1) {
    if (!(await isPidAliveForTest(realDaemonPid))) {
      dead = true;
      break;
    }
    await sleep(50);
  }
  assert.equal(dead, true);
});

test('R4: defaultCommand preserves daemon.json on slow/stalled health probe when PID is alive', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-r4-');
  const http = await import('node:http');
  const server = http.createServer((_req, _res) => {
    // Deliberately stall longer than isHealthy's 800ms timeout.
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(dataDir, { recursive: true, force: true });
  });

  const discoveryFile = path.join(dataDir, 'daemon.json');
  const discoveryPayload = {
    service: 'secrets-vault',
    pid: process.pid,
    port: server.address().port,
    token: 'stall-test-token',
    startedAt: new Date().toISOString(),
  };
  await fs.writeFile(discoveryFile, JSON.stringify(discoveryPayload), { mode: 0o600 });

  const result = await runCli(['--no-browser'], cliEnv(dataDir));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /did not respond to health checks in time/i);
  assert.match(result.stderr, /discovery file was kept intact/i);

  const preserved = JSON.parse(await fs.readFile(discoveryFile, 'utf8'));
  assert.deepEqual(preserved, discoveryPayload);
});

test('R6: restore holds exclusive daemon.lock, blocks startDaemon, and releases cleanly on error or success', async (t) => {
  const dataDir = await makeTempDir('secrets-cli-r6-');
  const sourceDir = await makeTempDir('secrets-cli-r6-src-');
  t.after(async () => {
    await fs.rm(dataDir, { recursive: true, force: true });
    await fs.rm(sourceDir, { recursive: true, force: true });
  });

  const lockFile = path.join(dataDir, 'daemon.lock');
  await fs.writeFile(
    lockFile,
    JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString(), kind: 'restore' }),
    { mode: 0o600 },
  );

  // startDaemon must refuse with RESTORE_IN_PROGRESS while restore holds the lock.
  await assert.rejects(
    startDaemon({ dataDir }),
    (error) => error.code === 'RESTORE_IN_PROGRESS',
  );

  // Another restore must also refuse and must NOT delete the active restore lock.
  const source = await createVaultFileAt(path.join(sourceDir, 'vault.json'), {
    passphrase: 'r6 restore test passphrase',
  });
  const blocked = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(blocked.status, 3);
  await fs.access(lockFile);

  await fs.unlink(lockFile);

  // Failed restore (invalid vault) releases daemon.lock cleanly.
  const invalid = path.join(sourceDir, 'bad.json');
  await fs.writeFile(invalid, '{broken');
  const bad = await runCli(['restore', invalid], cliEnv(dataDir));
  assert.equal(bad.status, 1);
  await assert.rejects(fs.access(lockFile), /ENOENT/);

  // Successful restore releases daemon.lock cleanly.
  const ok = await runCli(['restore', source], cliEnv(dataDir));
  assert.equal(ok.status, 0, ok.stderr);
  await assert.rejects(fs.access(lockFile), /ENOENT/);
});

test('S2: connect --scope project auto-appends to .git/info/exclude inside a git repo', async (t) => {
  const ctx = await makeHarnessEnv();
  const repoDir = path.join(ctx.root, 'repo');
  await fs.mkdir(repoDir, { recursive: true });
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const init = await new Promise((resolve) => {
    const child = spawn('git', ['init'], { cwd: repoDir, stdio: 'ignore' });
    child.on('close', resolve);
  });
  assert.equal(init, 0);

  const first = await runCli(
    ['connect', 'claude', '--scope', 'project', '--token', 'sva_git_exclude', '--no-verify'],
    ctx.env,
    { cwd: repoDir },
  );
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /Excluded \.mcp\.json from git via/);

  const excludePath = path.join(repoDir, '.git', 'info', 'exclude');
  const excludeText = await fs.readFile(excludePath, 'utf8');
  assert.match(excludeText, /^\.mcp\.json$/m);

  const ignored = await new Promise((resolve) => {
    const child = spawn('git', ['check-ignore', '-q', '.mcp.json'], { cwd: repoDir });
    child.on('close', resolve);
  });
  assert.equal(ignored, 0);

  // Re-running is idempotent and does not duplicate the entry.
  const second = await runCli(
    ['connect', 'claude', '--scope', 'project', '--token', 'sva_git_exclude', '--no-verify'],
    ctx.env,
    { cwd: repoDir },
  );
  assert.equal(second.status, 0, second.stderr);
  const excludeAgain = await fs.readFile(excludePath, 'utf8');
  assert.equal(excludeAgain.split(/\r?\n/).filter((l) => l.trim() === '.mcp.json').length, 1);
});

test('S3: connect --print redacts real tokens unless --with-token is passed', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const fromEnv = await runCli(['connect', 'claude', '--print'], {
    ...ctx.env,
    SECRETS_AGENT_TOKEN: 'sva_secret_env_token',
  });
  assert.equal(fromEnv.status, 0, fromEnv.stderr);
  assert.equal(fromEnv.stdout.includes('sva_secret_env_token'), false);
  assert.match(fromEnv.stdout, /<PASTE_YOUR_SVA_TOKEN_HERE>/);
  assert.match(fromEnv.stderr, /--with-token/);

  const fromFlag = await runCli(
    ['connect', 'claude', '--print', '--token', 'sva_secret_flag_token'],
    ctx.env,
  );
  assert.equal(fromFlag.status, 0, fromFlag.stderr);
  assert.equal(fromFlag.stdout.includes('sva_secret_flag_token'), false);
  assert.match(fromFlag.stdout, /<PASTE_YOUR_SVA_TOKEN_HERE>/);

  const explicit = await runCli(
    ['connect', 'claude', '--print', '--with-token'],
    { ...ctx.env, SECRETS_AGENT_TOKEN: 'sva_secret_env_token' },
  );
  assert.equal(explicit.status, 0, explicit.stderr);
  assert.equal(explicit.stdout.includes('sva_secret_env_token'), true);
});

test('S4: connect --token-file requires 0600 (zero group/other permission bits)', async (t) => {
  const ctx = await makeHarnessEnv();
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));

  const looseFile = path.join(ctx.root, 'loose-token.txt');
  await fs.writeFile(looseFile, 'sva_loose_file\n', { mode: 0o644 });
  await fs.chmod(looseFile, 0o644);

  const refused = await runCli(
    ['connect', 'cursor', '--token-file', looseFile, '--no-verify'],
    ctx.env,
  );
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /0644/);
  assert.match(refused.stderr, /chmod 600/);

  await fs.chmod(looseFile, 0o600);
  const ok = await runCli(
    ['connect', 'cursor', '--token-file', looseFile, '--no-verify'],
    ctx.env,
  );
  assert.equal(ok.status, 0, ok.stderr);
});

test('S5: opencode --version probe does not inherit SECRETS_AGENT_TOKEN', async (t) => {
  const ctx = await makeHarnessEnv('2.5.1');
  t.after(async () => fs.rm(ctx.root, { recursive: true, force: true }));
  const leakLog = path.join(ctx.root, 'opencode-env.log');
  const fakeOpencode = path.join(ctx.root, 'bin', 'opencode');
  await fs.writeFile(
    fakeOpencode,
    `#!/bin/sh\nprintf '%s' "\${SECRETS_AGENT_TOKEN:-NONE}" > "${leakLog}"\necho 2.5.1\n`,
    { mode: 0o755 },
  );

  const result = await runCli(['connect', 'opencode', '--no-verify'], {
    ...ctx.env,
    SECRETS_AGENT_TOKEN: 'sva_must_not_reach_opencode',
  });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(await fs.readFile(leakLog, 'utf8'), 'NONE');
});
