#!/usr/bin/env node
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  auditPath,
  defaultDataDir,
  discoveryPath,
  lockPath,
  vaultPath,
  ensureDataDir,
} from '../src/paths.mjs';
import { daemonRequest, readDiscovery } from '../src/daemon-client.mjs';
import { atomicWrite } from '../src/fsutil.mjs';
import { Vault } from '../src/vault.mjs';
import { connectCommand, defaultConfigPath, HARNESS_IDS } from '../src/connect.mjs';

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(fs.readFileSync(path.join(APP_ROOT, 'package.json'), 'utf8')).version;
const DATA_DIR = defaultDataDir();
const DISCOVERY = discoveryPath(DATA_DIR);
const LOG_FILE = path.join(DATA_DIR, 'daemon.log');

const LOG_ROTATE_BYTES = 5 * 1024 * 1024;

const CHROMIUM_BROWSERS = [
  'google-chrome',
  'google-chrome-stable',
  'google-chrome-beta',
  'chromium',
  'chromium-browser',
  'microsoft-edge',
  'microsoft-edge-stable',
  'brave-browser',
  'brave-browser-beta',
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findExecutable(name) {
  if (!name) return null;
  if (name.includes(path.sep)) {
    try {
      fs.accessSync(name, fs.constants.X_OK);
      return name;
    } catch {
      return null;
    }
  }
  const pathEntries = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const entry of pathEntries) {
    const candidate = path.join(entry, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // Keep searching.
    }
  }
  return null;
}

async function isHealthy(info) {
  if (!info || !Number.isInteger(info.port)) return false;
  try {
    const response = await fetch(`http://127.0.0.1:${info.port}/api/health`, {
      signal: AbortSignal.timeout(800),
    });
    if (!response.ok) return false;
    const payload = await response.json();
    return payload?.ok === true && payload?.service === 'secrets-vault';
  } catch {
    return false;
  }
}

function cleanChildEnv(env = process.env) {
  const cleaned = { ...env };
  delete cleaned.SECRETS_AGENT_TOKEN;
  return cleaned;
}

function openBrowser(url) {
  const childEnv = cleanChildEnv();
  // macOS-specific early path
  if (process.platform === 'darwin') {
    const openCmd = findExecutable('open');
    if (openCmd) {
      try {
        const child = spawn(openCmd, [url], {
          detached: true,
          stdio: 'ignore',
          env: childEnv,
        });
        child.on('error', () => {});
        child.unref();
        return openCmd;
      } catch {
        // Fall through
      }
    }
  }

  if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
    return null;
  }

  for (const name of CHROMIUM_BROWSERS) {
    const executable = findExecutable(name);
    if (!executable) continue;
    try {
      const child = spawn(executable, [url], {
        detached: true,
        stdio: 'ignore',
        env: childEnv,
      });
      child.on('error', () => {});
      child.unref();
      return executable;
    } catch {
      // Try the next browser.
    }
  }

  const xdgOpen = findExecutable('xdg-open');
  if (xdgOpen) {
    try {
      const child = spawn(xdgOpen, [url], {
        detached: true,
        stdio: 'ignore',
        env: childEnv,
      });
      child.on('error', () => {});
      child.unref();
      return xdgOpen;
    } catch {
      // Fall through and print the URL.
    }
  }
  return null;
}

async function waitForDaemon() {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const info = await readDiscovery();
    if (await isHealthy(info)) return info;
    await sleep(100);
  }
  throw new Error(`The daemon did not become ready. See ${LOG_FILE}`);
}

/** Rotates daemon.log -> daemon.log.1 when the current log reaches the cap. */
function rotateDaemonLog() {
  try {
    if (fs.statSync(LOG_FILE).size >= LOG_ROTATE_BYTES) {
      fs.rmSync(`${LOG_FILE}.1`, { force: true });
      fs.renameSync(LOG_FILE, `${LOG_FILE}.1`);
    }
  } catch {
    // Missing or unreadable log: nothing to rotate.
  }
}

async function openBrowserOrUrl(url) {
  const opened = openBrowser(url);
  if (opened) {
    console.log(`Secrets UI: ${url} (if the tab did not open, run "Secrets status" or open that URL).`);
  } else {
    console.log(`Open ${url} in a Chromium-based browser.`);
  }
  return opened;
}

function parseOptions(args) {
  const options = {};
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--json') options.json = true;
    else if (args[i] === '--force') options.force = true;
    else if (args[i] === '--no-browser') options.noBrowser = true;
    else if (args[i] === '--out') options.out = args[++i];
    else if (args[i] === '--limit') options.limitRaw = args[++i];
    else options.unknown = args[i];
  }
  return options;
}

function homeDir() {
  return process.env.HOME || os.homedir();
}

function xdgConfigDir() {
  return process.env.XDG_CONFIG_HOME || path.join(homeDir(), '.config');
}

/** Formats a POSIX mode as `0700` / `0600` without reading file contents. */
function modeString(mode) {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

const STATE_FILE_NAMES = [
  'vault.json',
  'vault.json.pre-restore',
  'usage.json',
  'daemon.json',
  'daemon.lock',
  'audit.log',
  'audit.log.1',
  'daemon.log',
  'daemon.log.1',
];

/** Skill install roots. Each one is checked for `secrets-vault/SKILL.md` only. */
const SKILL_DIRS = [
  ['agents', () => path.join(homeDir(), '.agents', 'skills')],
  ['opencode', () => path.join(xdgConfigDir(), 'opencode', 'skills')],
  ['claude', () => path.join(homeDir(), '.claude', 'skills')],
  ['gemini', () => path.join(homeDir(), '.gemini', 'skills')],
  ['qwen', () => path.join(homeDir(), '.qwen', 'skills')],
  ['copilot', () => path.join(homeDir(), '.copilot', 'skills')],
  ['codex', () => path.join(homeDir(), '.codex', 'skills')],
  ['cursor', () => path.join(homeDir(), '.cursor', 'skills')],
];

async function inspectInstall() {
  const binDir = path.join(homeDir(), '.local', 'bin');
  const links = [];
  const issues = [];
  for (const name of ['BaseVault', 'Secrets']) {
    const linkPath = path.join(binDir, name);
    const entry = { name, path: linkPath, exists: false, ok: false, target: null };
    try {
      const stat = await fsp.lstat(linkPath);
      entry.exists = true;
      if (stat.isSymbolicLink()) {
        entry.target = await fsp.readlink(linkPath);
        const resolved = path.resolve(binDir, entry.target);
        const real = await fsp.stat(resolved).catch(() => null);
        entry.ok = Boolean(real?.isFile());
      } else {
        entry.target = linkPath;
        entry.ok = stat.isFile();
      }
    } catch {
      // Missing link.
    }
    if (!entry.ok) issues.push(`${name} is not installed at ${linkPath}. Run ./install.sh.`);
    links.push(entry);
  }
  return { ok: issues.length === 0, binDir, links, issues };
}

/** Checks state directory and file modes only; never reads or prints values. */
async function inspectState(dataDir) {
  const state = { path: dataDir, exists: false, mode: null, ok: true, files: [], issues: [] };
  let stat;
  try {
    stat = await fsp.stat(dataDir);
  } catch {
    return state;
  }
  state.exists = true;
  if (!stat.isDirectory()) {
    state.ok = false;
    state.issues.push(`${dataDir} is not a directory.`);
    return state;
  }
  state.mode = modeString(stat.mode);
  if ((stat.mode & 0o077) !== 0) {
    state.ok = false;
    state.issues.push(`The state directory is ${state.mode}; it must be 0700.`);
  }
  for (const name of STATE_FILE_NAMES) {
    const fileStat = await fsp.stat(path.join(dataDir, name)).catch(() => null);
    if (!fileStat || !fileStat.isFile()) continue;
    const mode = modeString(fileStat.mode);
    const ok = (fileStat.mode & 0o077) === 0;
    state.files.push({ name, mode, ok });
    if (!ok) {
      state.ok = false;
      state.issues.push(`${name} is ${mode}; state files must be 0600.`);
    }
  }
  return state;
}

async function inspectDaemon() {
  const info = await readDiscovery();
  if (!info || !(await isHealthy(info))) {
    return { running: false, version: null, locked: null, port: null };
  }
  try {
    const payload = await daemonRequest('/mcp-api/status');
    return {
      running: true,
      version: payload.version ?? null,
      locked: Boolean(payload.locked),
      port: info.port,
    };
  } catch {
    return { running: true, version: null, locked: null, port: info.port };
  }
}

async function inspectSkills() {
  const entries = [];
  for (const [id, dirFor] of SKILL_DIRS) {
    const target = path.join(dirFor(), 'secrets-vault');
    const stat = await fsp.stat(path.join(target, 'SKILL.md')).catch(() => null);
    entries.push({ id, path: target, installed: Boolean(stat?.isFile()) });
  }
  return entries;
}

/** Reports harness config presence only. It never reads the files. */
async function inspectHarnesses() {
  const entries = [];
  for (const id of HARNESS_IDS) {
    if (id === 'generic') continue;
    let file = null;
    try {
      file = defaultConfigPath(id, 'user');
    } catch {
      file = null;
    }
    let exists = false;
    if (file) {
      const stat = await fsp.stat(file).catch(() => null);
      exists = Boolean(stat?.isFile());
    }
    entries.push({ id, path: file, exists });
  }
  return entries;
}

function printDoctor(report) {
  console.log('NeuroSync BaseVault doctor');
  console.log('');
  console.log(
    `Node.js:   ${report.node.version} (${report.node.ok ? 'ok' : 'FAIL'}, needs ${report.node.required})`,
  );
  console.log(`Install:   ${report.install.ok ? 'ok' : 'FAIL'}  ${report.install.binDir}`);
  for (const link of report.install.links) {
    console.log(`  ${link.name}: ${link.ok ? 'ok' : 'missing'}  ${link.path}`);
  }
  const stateLabel = report.state.exists ? report.state.mode : 'not created yet';
  console.log(`State:     ${stateLabel}  ${report.state.path}`);
  for (const file of report.state.files) {
    console.log(`  ${file.name}: ${file.mode}${file.ok ? '' : '  (FAIL, must be 0600)'}`);
  }
  let daemonLabel = 'stopped';
  if (report.daemon.running) {
    const version = report.daemon.version ? `, version ${report.daemon.version}` : '';
    const lock = report.daemon.locked === null ? '' : report.daemon.locked ? ', locked' : ', unlocked';
    daemonLabel = `running on 127.0.0.1:${report.daemon.port}${version}${lock}`;
  }
  console.log(`Daemon:    ${daemonLabel}`);
  const installed = report.skills.filter((skill) => skill.installed);
  console.log(`Skills:    ${installed.length} of ${report.skills.length} installed`);
  for (const skill of installed) console.log(`  ${skill.id}: ${skill.path}`);
  const found = report.harnesses.filter((harness) => harness.exists);
  console.log(`Harness configs found: ${found.length}`);
  for (const harness of found) console.log(`  ${harness.id}: ${harness.path}`);
  for (const issue of [...report.install.issues, ...report.state.issues]) {
    console.log(`! ${issue}`);
  }
  console.log('');
  console.log(
    report.ok
      ? 'Result: healthy. A stopped daemon does not affect the result.'
      : 'Result: problems found. Fix the items marked FAIL or !.',
  );
}

async function doctorCommand(options) {
  const [major] = process.versions.node.split('.').map(Number);
  const node = { version: process.versions.node, required: '>=24.0.0', ok: major >= 24 };
  const install = await inspectInstall();
  const state = await inspectState(DATA_DIR);
  const daemon = await inspectDaemon();
  const skills = await inspectSkills();
  const harnesses = await inspectHarnesses();
  const ok = node.ok && install.ok && state.ok;
  const report = { ok, node, install, state, daemon, skills, harnesses };
  if (options.json) console.log(JSON.stringify(report, null, 2));
  else printDoctor(report);
  if (!ok) process.exitCode = 1;
}

const AUDIT_TAIL_BYTES = 64 * 1024;

async function readAuditLines(file) {
  let handle = null;
  try {
    handle = await fsp.open(file, 'r');
    const { size } = await handle.stat();
    if (!Number.isFinite(size) || size <= 0) return [];
    const offset = Math.max(0, size - AUDIT_TAIL_BYTES);
    const length = size - offset;
    const buffer = Buffer.allocUnsafe(length);
    let total = 0;
    while (total < length) {
      const { bytesRead } = await handle.read(buffer, total, length - total, offset + total);
      if (bytesRead <= 0) break;
      total += bytesRead;
    }
    let text = buffer.subarray(0, total).toString('utf8');
    if (offset > 0) {
      const firstNewline = text.indexOf('\n');
      if (firstNewline === -1) return [];
      text = text.slice(firstNewline + 1);
    }
    const entries = [];
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (
          parsed &&
          typeof parsed === 'object' &&
          !Array.isArray(parsed) &&
          typeof parsed.ts === 'string' &&
          typeof parsed.event === 'string'
        ) {
          entries.push(parsed);
        }
      } catch {
        // Ignore truncated or malformed audit lines.
      }
    }
    return entries;
  } catch (error) {
    if (error?.code === 'ENOENT') return [];
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

function parseAuditLimit(raw) {
  if (raw === undefined) return 25;
  if (!/^[0-9]+$/.test(String(raw))) return null;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1 || value > 100) return null;
  return value;
}

async function auditCommand(options) {
  const limit = parseAuditLimit(options.limitRaw);
  if (limit === null) {
    console.error('--limit must be a whole number from 1 to 100.');
    process.exitCode = 1;
    return;
  }
  const current = await readAuditLines(auditPath(DATA_DIR));
  let combined = current;
  if (combined.length < limit) {
    const previous = await readAuditLines(`${auditPath(DATA_DIR)}.1`);
    if (previous.length > 0) combined = previous.concat(current);
  }
  const events = combined.slice(-limit).reverse();
  if (options.json) {
    console.log(JSON.stringify({ events }, null, 2));
    return;
  }
  if (events.length === 0) {
    console.log('No audit events yet.');
    return;
  }
  for (const event of events) {
    const { ts, event: name, ...rest } = event;
    const detail = Object.keys(rest).length > 0 ? `  ${JSON.stringify(rest)}` : '';
    console.log(`${ts}  ${name}${detail}`);
  }
}

async function readLockFile() {
  try {
    return JSON.parse(await fsp.readFile(lockPath(DATA_DIR), 'utf8'));
  } catch {
    return null;
  }
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
  } catch (error) {
    return error.code === 'EPERM';
  }
  if (process.platform === 'linux') {
    try {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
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

function readLinuxProcStartTime(pid) {
  if (process.platform !== 'linux' || !Number.isInteger(pid) || pid <= 0) return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const closeParen = stat.lastIndexOf(')');
    if (closeParen === -1) return null;
    const fields = stat.slice(closeParen + 2).trim().split(/\s+/);
    return fields[19] || null;
  } catch {
    return null;
  }
}

function isProcessLikelyAlive(pid, expectedStartTime = null) {
  if (!pidAlive(pid)) return false;
  if (process.platform === 'linux' && expectedStartTime) {
    const actual = readLinuxProcStartTime(pid);
    if (actual !== null && actual !== String(expectedStartTime)) return false;
  }
  return true;
}

async function verifyDaemonProcess(pid, expectedStartTime = null) {
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) {
    return { ok: false, alive: false, reason: 'invalid-pid' };
  }
  if (!pidAlive(pid)) {
    return { ok: false, alive: false, reason: 'dead' };
  }

  if (process.platform === 'linux') {
    let rawCmdline;
    try {
      rawCmdline = await fsp.readFile(`/proc/${pid}/cmdline`, 'utf8');
    } catch (error) {
      if (error?.code === 'ENOENT') {
        return { ok: false, alive: false, reason: 'dead' };
      }
      return { ok: false, alive: true, reason: 'unreadable-proc' };
    }
    const args = rawCmdline.split('\0').filter(Boolean);
    const matchesDaemon = args.some(
      (arg) =>
        arg === 'daemon-main.mjs' ||
        arg.endsWith('/daemon-main.mjs') ||
        arg.endsWith('\\daemon-main.mjs'),
    );
    if (!matchesDaemon) {
      return { ok: false, alive: true, reason: 'cmdline-mismatch' };
    }
    if (expectedStartTime) {
      const actualStartTime = readLinuxProcStartTime(pid);
      if (actualStartTime !== null && actualStartTime !== String(expectedStartTime)) {
        return { ok: false, alive: true, reason: 'start-time-mismatch' };
      }
    }
    return { ok: true, alive: true, reason: 'verified' };
  }

  const probe = spawnSync('ps', ['-p', String(pid), '-o', 'command='], {
    encoding: 'utf8',
    timeout: 1000,
    env: cleanChildEnv(),
  });
  if (probe.status === 0 && !String(probe.stdout || '').includes('daemon-main.mjs')) {
    return { ok: false, alive: true, reason: 'cmdline-mismatch' };
  }
  return { ok: true, alive: true, reason: 'verified' };
}

async function stopCommand() {
  const info = await readDiscovery();
  const lock = await readLockFile();
  const healthy = Boolean(info) && (await isHealthy(info));
  if (healthy) {
    // Lock first so the key is wiped even if the process is wedged.
    await daemonRequest('/mcp-api/lock', { method: 'POST', body: {} }).catch(() => {});
  }

  const infoPid = Number(info?.pid);
  const lockPid = Number(lock?.pid);
  let targetPid = null;
  let expectedStartTime = null;

  // Prefer a verified healthy discovery PID over a mismatched lock PID.
  if (healthy && Number.isInteger(infoPid) && infoPid > 0) {
    targetPid = infoPid;
    expectedStartTime = info?.procStartTime ?? (lockPid === infoPid ? lock?.procStartTime : null);
  } else if (Number.isInteger(lockPid) && lockPid > 0) {
    targetPid = lockPid;
    expectedStartTime = lock?.procStartTime ?? (infoPid === lockPid ? info?.procStartTime : null);
  } else if (Number.isInteger(infoPid) && infoPid > 0) {
    targetPid = infoPid;
    expectedStartTime = info?.procStartTime ?? null;
  }

  if (!targetPid || targetPid === process.pid) {
    if (!info && !lock) {
      console.log('Secrets daemon is not running.');
      return;
    }
    await fsp.rm(lockPath(DATA_DIR), { force: true }).catch(() => {});
    await fsp.rm(DISCOVERY, { force: true }).catch(() => {});
    console.log(
      healthy ? 'Secrets daemon stopped. The vault is locked.' : 'Secrets daemon is not running.',
    );
    return;
  }

  const check = await verifyDaemonProcess(targetPid, expectedStartTime);
  if (check.alive && !check.ok) {
    console.error(
      `Cannot stop the daemon: PID ${targetPid} does not belong to a Secrets daemon (${check.reason}); refusing to signal or remove runtime files.`,
    );
    process.exitCode = 1;
    return;
  }

  let alive = check.alive;
  if (alive) {
    try {
      process.kill(targetPid, 'SIGTERM');
    } catch (error) {
      if (error.code !== 'ESRCH') {
        console.error(`Cannot stop the daemon (pid ${targetPid}): ${error.code || error.message}.`);
        process.exitCode = 1;
        return;
      }
      alive = false;
    }
  }

  const deadline = Date.now() + 3000;
  while (alive && Date.now() < deadline) {
    if (!pidAlive(targetPid)) {
      alive = false;
      break;
    }
    await sleep(100);
  }

  if (alive) {
    console.error(`The daemon (pid ${targetPid}) did not exit within 3 seconds.`);
    process.exitCode = 1;
    return;
  }

  // Confirmed dead: clean up discovery and owned/stale lock files.
  await fsp.rm(DISCOVERY, { force: true }).catch(() => {});
  if (
    !Number.isInteger(lockPid) ||
    lockPid <= 0 ||
    lockPid === targetPid ||
    !isProcessLikelyAlive(lockPid, lock?.procStartTime)
  ) {
    await fsp.rm(lockPath(DATA_DIR), { force: true }).catch(() => {});
  }

  if (healthy || check.ok) console.log('Secrets daemon stopped. The vault is locked.');
  else console.log('Secrets daemon is not running.');
}

function usage() {
  console.log(`NeuroSync BaseVault — Sovereign Secrets & Credential Vault

Usage:
  BaseVault [command]
  secrets [command]   (compatible alias; installed as Secrets)

Commands:
  BaseVault [--no-browser]
                  Start the daemon (if needed) and open the web UI.
                  --no-browser starts the daemon and prints the URL only.
  secrets status [--json]   Report whether the daemon and vault are unlocked
  secrets stop     Lock the vault and stop the daemon
  secrets doctor [--json]
                  Check Node, the installed commands, state permissions,
                  the daemon, installed skills, and harness config presence
  secrets audit [--limit N] [--json]
                  Print recent metadata-only audit events
                  (default 25, 1-100, newest first)
  secrets lock     Lock the vault now and wipe the in-memory key
  secrets backup [--out DIR]
                  Copy vault.json to DIR/secrets-backup-<ISO>/vault.json
  secrets restore <file> [--force]
                  Restore vault.json from <file> (daemon must be stopped).
                  --force is a no-op compatibility flag; restore never prompts
                  either way.
  secrets connect <harness>
                  Configure the MCP server for an AI coding harness.
                  Harnesses: opencode, claude, cursor, antigravity (agy),
                  windsurf, cline, roo, codex, freebuff, qwen, vscode (copilot),
                  zed, generic. Use --print for a snippet.
  secrets mcp     Run the MCP server on stdio (used by client configs)
  secrets ui      Open the web UI only
  secrets version  Print the version
  secrets --help   Print this help

Environment:
  SECRETS_UI_IDLE_MS   How long the browser stays stepped-up (default 600000)
  SECRETS_DATA_DIR     Override the state directory
  SECRETS_AGENT_TOKEN  Agent token forwarded by the MCP server`);
}

function printStatus(payload, port) {
  console.log(`Daemon: http://127.0.0.1:${port}/`);
  console.log(`Version: ${payload.version || VERSION}`);
  console.log(payload.locked ? 'Vault: locked' : 'Vault: unlocked');
  const methods = Array.isArray(payload.methods) ? payload.methods : [];
  console.log(`Methods: ${methods.length > 0 ? methods.join(', ') : 'none'}`);
  if (!payload.locked && Array.isArray(payload.projects)) {
    console.log(`Projects: ${payload.projects.length > 0 ? payload.projects.join(', ') : 'none'}`);
  }
}

async function statusCommand(options) {
  const info = await readDiscovery();
  if (!info || !(await isHealthy(info))) {
    if (options.json) {
      console.log(JSON.stringify({ ok: false, error: 'Secrets daemon is not running.' }));
    } else {
      console.log('Secrets daemon is not running.');
    }
    process.exitCode = 2;
    return;
  }
  try {
    const payload = await daemonRequest('/mcp-api/status');
    if (options.json) console.log(JSON.stringify(payload));
    else printStatus(payload, info.port);
  } catch (error) {
    if (options.json) {
      console.log(JSON.stringify({ ok: false, error: error.message }));
    } else {
      console.log('Secrets daemon is not running.');
    }
    process.exitCode = 2;
  }
}

async function lockCommand() {
  const info = await readDiscovery();
  if (!info || !(await isHealthy(info))) {
    console.log('Secrets daemon is not running.');
    process.exitCode = 2;
    return;
  }
  try {
    const payload = await daemonRequest('/mcp-api/lock', { method: 'POST', body: {} });
    console.log(
      payload.deferred ? 'Vault is locking after in-flight work drains.' : 'Vault locked.',
    );
  } catch (error) {
    console.log('Secrets daemon is not running.');
    process.exitCode = 2;
  }
}

async function backupCommand(options) {
  const targetDir = options.out ?? DATA_DIR;
  const source = vaultPath(DATA_DIR);
  let content;
  try {
    content = await fsp.readFile(source);
  } catch {
    console.error(`No vault.json found at ${source}.`);
    process.exitCode = 1;
    return;
  }
  const iso = new Date().toISOString();
  const targetDirPath = path.join(targetDir, `secrets-backup-${iso}`);
  await fsp.mkdir(targetDirPath, { recursive: true });
  await atomicWrite(path.join(targetDirPath, 'vault.json'), content, { mode: 0o600 });
  console.log(`Backup written to ${path.join(targetDirPath, 'vault.json')}`);
}

async function acquireRestoreLock(lockFile) {
  await ensureDataDir(DATA_DIR);
  const procStartTime = readLinuxProcStartTime(process.pid);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const handle = await fsp.open(lockFile, 'wx', 0o600);
      try {
        await handle.writeFile(
          JSON.stringify({
            pid: process.pid,
            startedAt: new Date().toISOString(),
            kind: 'restore',
            ...(procStartTime ? { procStartTime } : {}),
          }),
          'utf8',
        );
      } finally {
        await handle.close();
      }
      return true;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let existing = null;
      try {
        existing = JSON.parse(await fsp.readFile(lockFile, 'utf8'));
      } catch {
        // A malformed lock is treated as stale.
      }
      const existingPid = Number(existing?.pid);
      if (
        existing &&
        Number.isInteger(existingPid) &&
        existingPid > 0 &&
        existingPid !== process.pid &&
        isProcessLikelyAlive(existingPid, existing?.procStartTime)
      ) {
        return false;
      }
      await fsp.unlink(lockFile).catch(() => {});
    }
  }
  return false;
}

async function releaseRestoreLock(lockFile) {
  try {
    const existing = JSON.parse(await fsp.readFile(lockFile, 'utf8'));
    if (Number(existing?.pid) === process.pid) {
      await fsp.unlink(lockFile).catch(() => {});
    }
  } catch {
    // Missing or unreadable lock; nothing owned to release.
  }
}

async function restoreCommand(args) {
  let file = null;
  let force = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--force') force = true;
    else if (!file) file = args[i];
  }
  // `--force` intentionally has no interactive counterpart: restore already
  // runs without prompting, and the flag is accepted for script compatibility.
  void force;
  if (!file) {
    console.error('Usage: secrets restore <file> [--force]');
    process.exitCode = 1;
    return;
  }

  const info = await readDiscovery();
  if (info && (await isHealthy(info))) {
    console.error('The daemon is running. Stop it before restoring.');
    process.exitCode = 3;
    return;
  }

  const lockFile = lockPath(DATA_DIR);
  const acquired = await acquireRestoreLock(lockFile);
  if (!acquired) {
    console.error('The daemon is running. Stop it before restoring.');
    process.exitCode = 3;
    return;
  }

  try {
    // Re-check discovery after acquiring daemon.lock to close any TOCTOU window.
    const postLockInfo = await readDiscovery();
    if (postLockInfo && (await isHealthy(postLockInfo))) {
      console.error('The daemon is running. Stop it before restoring.');
      process.exitCode = 3;
      return;
    }

    let sourceBytes;
    try {
      sourceBytes = await fsp.readFile(file);
    } catch {
      console.error(`Cannot read vault file ${file}.`);
      process.exitCode = 1;
      return;
    }

    try {
      // Validation happens before the live vault is touched.
      await Vault.load(file);
    } catch (error) {
      console.error(`Invalid vault file: ${error?.message || error}`);
      process.exitCode = 1;
      return;
    }

    const current = vaultPath(DATA_DIR);
    // Safety backup of the current vault.json before the swap. A failure to
    // write it aborts the restore instead of replacing the live vault without
    // a recovery copy.
    let currentContent = null;
    try {
      currentContent = await fsp.readFile(current);
    } catch {
      // No live vault yet; nothing to back up.
    }
    if (currentContent !== null) {
      try {
        await atomicWrite(`${current}.pre-restore`, currentContent, { mode: 0o600 });
      } catch (error) {
        console.error(`Cannot write the safety backup: ${error.message}`);
        process.exitCode = 1;
        return;
      }
    }
    await atomicWrite(current, sourceBytes, { mode: 0o600 });
    console.log(`Restored ${file} to ${current}`);
  } finally {
    await releaseRestoreLock(lockFile);
  }
}

async function uiCommand() {
  const info = await readDiscovery();
  if (!info || !(await isHealthy(info))) {
    console.log('Secrets daemon is not running.');
    process.exitCode = 2;
    return;
  }
  await openBrowserOrUrl(`http://127.0.0.1:${info.port}/`);
}

async function defaultCommand(options = {}) {
  await ensureDataDir(DATA_DIR);

  let info = await readDiscovery();
  if (info && Number.isInteger(info.port)) {
    const backoffs = [0, 250, 500];
    for (const delay of backoffs) {
      if (delay > 0) {
        await sleep(delay);
        info = (await readDiscovery()) ?? info;
      }
      if (await isHealthy(info)) {
        const url = `http://127.0.0.1:${info.port}/`;
        if (options.noBrowser) console.log(`Secrets UI: ${url}`);
        else await openBrowserOrUrl(url);
        return;
      }
    }

    const lock = await readLockFile();
    const discoveryPid = Number(info?.pid);
    const lockPid = Number(lock?.pid);
    const discoveryAlive = isProcessLikelyAlive(discoveryPid, info?.procStartTime);
    const lockAlive = isProcessLikelyAlive(lockPid, lock?.procStartTime);
    if (discoveryAlive || lockAlive) {
      const livePid = discoveryAlive ? discoveryPid : lockPid;
      throw new Error(
        `The running Secrets daemon (pid ${livePid}) did not respond to health checks in time. Its discovery file was kept intact; retry in a moment or run "Secrets stop" to restart it.`,
      );
    }

    // Confirmed dead: remove stale discovery so readiness checks cannot read old data.
    await fsp.unlink(DISCOVERY).catch(() => {});
  } else if (info !== null) {
    const lock = await readLockFile();
    const lockPid = Number(lock?.pid);
    if (isProcessLikelyAlive(lockPid, lock?.procStartTime)) {
      throw new Error(
        `The running Secrets daemon (pid ${lockPid}) did not respond to health checks in time. Its discovery file was kept intact; retry in a moment or run "Secrets stop" to restart it.`,
      );
    }
    await fsp.unlink(DISCOVERY).catch(() => {});
  }

  rotateDaemonLog();
  const logHandle = fs.openSync(LOG_FILE, 'a', 0o600);
  try {
    fs.chmodSync(LOG_FILE, 0o600);
  } catch {
    // The state directory is already restricted; best effort only.
  }
  let child;
  try {
    child = spawn(process.execPath, [path.join(APP_ROOT, 'src', 'daemon-main.mjs')], {
      cwd: APP_ROOT,
      detached: true,
      stdio: ['ignore', logHandle, logHandle],
      env: cleanChildEnv(),
    });
  } finally {
    fs.closeSync(logHandle);
  }
  child.on('error', () => {});
  child.unref();

  info = await waitForDaemon();
  const url = `http://127.0.0.1:${info.port}/`;
  if (options.noBrowser) console.log(`Secrets UI: ${url}`);
  else await openBrowserOrUrl(url);
}

async function main() {
  const argv = process.argv.slice(2);
  const command = argv[0];
  if (command === 'version') {
    console.log(`NeuroSync BaseVault ${VERSION}`);
    return;
  }
  if (command === '--help' || command === '-h' || command === 'help') {
    usage();
    return;
  }
  if (command === 'status') {
    await statusCommand(parseOptions(argv.slice(1)));
    return;
  }
  if (command === 'lock') {
    await lockCommand();
    return;
  }
  if (command === 'stop') {
    await stopCommand();
    return;
  }
  if (command === 'doctor') {
    await doctorCommand(parseOptions(argv.slice(1)));
    return;
  }
  if (command === 'audit') {
    await auditCommand(parseOptions(argv.slice(1)));
    return;
  }
  if (command === 'backup') {
    await backupCommand(parseOptions(argv.slice(1)));
    return;
  }
  if (command === 'restore') {
    await restoreCommand(argv.slice(1));
    return;
  }
  if (command === 'connect') {
    await connectCommand(argv.slice(1));
    return;
  }
  if (command === 'mcp') {
    // The MCP server owns stdio for its whole lifetime; import it last so no
    // CLI output can corrupt the JSON-RPC stream.
    await import('../src/mcp.mjs');
    return;
  }
  if (command === 'ui') {
    await uiCommand();
    return;
  }
  if (command && !command.startsWith('-')) {
    usage();
    process.exitCode = 1;
    return;
  }
  const options = parseOptions(argv);
  if (options.unknown) {
    console.error(`Unknown option: ${options.unknown}`);
    usage();
    process.exitCode = 1;
    return;
  }
  await defaultCommand(options);
}

main().catch((error) => {
  console.error(`Secrets could not start: ${error.message}`);
  process.exit(1);
});
