import fs from 'node:fs';
import fsp from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { constantTimeEqual, generateStepUpToken, randomToken } from './crypto.mjs';
import { atomicWrite } from './fsutil.mjs';
import { GitError, gitClone } from './git.mjs';
import {
  OutboundError,
  performSecretRequest,
  prepareSecretRequestSpec,
  validateOutboundUrl,
} from './outbound.mjs';
import {
  auditPath,
  defaultDataDir,
  discoveryPath,
  ensureDataDir,
  lockPath as lockPathFor,
  vaultPath as vaultPathFor,
} from './paths.mjs';
import { Vault, VaultError } from './vault.mjs';

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(APP_ROOT, 'public');
const PACKAGE_VERSION = JSON.parse(
  fs.readFileSync(path.join(APP_ROOT, 'package.json'), 'utf8'),
).version;
const DEFAULT_UI_IDLE_MS = 10 * 60 * 1000;
const MIN_UI_IDLE_MS = 30 * 1000;
const MAX_BODY_BYTES = 1024 * 1024;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_UNLOCK_WINDOW_MS = 60 * 1000;
const DEFAULT_UNLOCK_MAX_FAILURES = 10;
const DEFAULT_UNLOCK_GLOBAL_MAX_FAILURES = 50;
const DEFAULT_LOCK_DRAIN_MS = 60 * 1000;
const REVEAL_WINDOW_MS = 120 * 1000;
const MAX_PENDING_STEP_UP_TOKENS = 20;
const DEFAULT_AUDIT_ROTATE_BYTES = 5 * 1024 * 1024;
const AUDIT_TAIL_MAX_BYTES = 64 * 1024;
const AUDIT_DEFAULT_LIMIT = 25;
const AUDIT_MAX_LIMIT = 100;
const DEFAULT_SCAFFOLD_WINDOW_MS = 60 * 1000;
const DEFAULT_SCAFFOLD_MAX_REQUESTS = 20;
const DEFAULT_SCAFFOLD_GLOBAL_MAX_REQUESTS = 60;
const ALLOWED_SCAFFOLD_KEYS = new Set(['project', 'name', 'allowedOrigins', 'note']);

async function readTailJsonLines(filePath, maxBytes = AUDIT_TAIL_MAX_BYTES) {
  let handle = null;
  try {
    handle = await fsp.open(filePath, 'r');
    const { size } = await handle.stat();
    if (!Number.isFinite(size) || size <= 0) return [];
    const offset = Math.max(0, size - maxBytes);
    const length = size - offset;
    const buffer = Buffer.allocUnsafe(length);
    let totalRead = 0;
    while (totalRead < length) {
      const { bytesRead } = await handle.read(buffer, totalRead, length - totalRead, offset + totalRead);
      if (bytesRead <= 0) break;
      totalRead += bytesRead;
    }
    let text = buffer.subarray(0, totalRead).toString('utf8');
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

function resolveUiIdleMs() {
  const raw = process.env.SECRETS_UI_IDLE_MS ?? process.env.SECRETS_LOCK_TIMEOUT_MS;
  if (raw === undefined || raw === '') return DEFAULT_UI_IDLE_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_UI_IDLE_MS;
  return Math.max(MIN_UI_IDLE_MS, Math.floor(parsed));
}

class HttpError extends Error {
  constructor(status, message, headers = {}, details = null) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.headers = headers;
    this.details = details;
  }
}

function securityHeaders() {
  return {
    'Content-Security-Policy':
      "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text) {
  const body = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': body.length,
  });
  res.end(body);
}

function parseCookies(header = '') {
  const cookies = {};
  for (const part of String(header).split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(part.slice(index + 1).trim());
    } catch {
      // Ignore malformed cookie values.
    }
  }
  return cookies;
}

async function readJson(req) {
  const contentType = String(req.headers['content-type'] || '');
  if (!contentType.toLowerCase().startsWith('application/json')) {
    throw new HttpError(415, 'Content-Type must be application/json.');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Request body is too large.');
    }
    chunks.push(chunk);
  }
  if (size === 0) throw new HttpError(400, 'Request body is required.');
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'Request body is not valid JSON.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.');
  }
  return body;
}

function codedError(status, message, code) {
  return new HttpError(status, message, {}, { code });
}

function mapError(error) {
  if (error instanceof HttpError) return error;
  if (error instanceof OutboundError) {
    return codedError(400, error.message, error.code || 'OUTBOUND');
  }
  if (error instanceof VaultError) {
    switch (error.code) {
      case 'VALIDATION':
        return new HttpError(400, error.message);
      case 'BAD_CREDENTIAL':
        return new HttpError(401, 'Unable to unlock the vault.');
      case 'LOCKED':
        return codedError(401, 'Vault is locked. Unlock it in the browser (run `Secrets`).', 'LOCKED');
      case 'STEP_UP_REQUIRED':
        return codedError(401, error.message, 'STEP_UP_REQUIRED');
      case 'AGENT_UNAUTHORIZED':
        return codedError(401, error.message, 'AGENT_UNAUTHORIZED');
      case 'PROJECT_NOT_ALLOWED':
        return codedError(403, error.message, 'PROJECT_NOT_ALLOWED');
      case 'DESTINATION_NOT_ALLOWED':
        return codedError(403, error.message, 'DESTINATION_NOT_ALLOWED');
      case 'NOT_FOUND':
        return new HttpError(404, error.message);
      case 'CONFLICT':
      case 'VAULT_EXISTS':
        return new HttpError(409, error.message);
      case 'SECRET_PENDING':
        return codedError(409, error.message, 'SECRET_PENDING');
      case 'ROTATION_IN_PROGRESS':
        return new HttpError(409, error.message, { 'Retry-After': '1' }, { code: 'ROTATION_IN_PROGRESS' });
      case 'SECONDARY_SLOT_REQUIRED':
        return new HttpError(409, error.message, {}, {
          code: 'SECONDARY_SLOT_REQUIRED',
          ...(error.details?.method ? { method: error.details.method } : {}),
        });
      case 'PROJECT_DELETE_COLLISION':
        return new HttpError(409, error.message, {}, {
          code: 'PROJECT_DELETE_COLLISION',
          collisions: Array.isArray(error.details?.collisions) ? error.details.collisions : [],
        });
      case 'LOCKING':
        return codedError(423, error.message, 'LOCKING');
      case 'MIGRATION_FAILED':
        return codedError(500, error.message, 'MIGRATION_FAILED');
      case 'CORRUPT':
        return codedError(500, 'The vault file is damaged and cannot be used.', 'CORRUPT');
      default:
        return new HttpError(500, 'The vault could not complete the request.');
    }
  }
  return null;
}

function sendError(res, error) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const mapped = mapError(error);
  if (mapped) {
    const payload = mapped.details
      ? { error: mapped.message, ...mapped.details }
      : { error: mapped.message };
    sendJson(res, mapped.status, payload, mapped.headers);
    return;
  }
  // Never include request payloads or secrets in logs.
  console.error('[secrets] internal error:', error?.stack || error?.message || String(error));
  sendJson(res, 500, { error: 'Internal server error.' });
}

async function readDiscoveryFile(file) {
  try {
    return JSON.parse(await fsp.readFile(file, 'utf8'));
  } catch {
    return null;
  }
}

function processAlive(pid) {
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

function readProcStartTime(pid) {
  if (process.platform !== 'linux' || !Number.isInteger(pid) || pid <= 0) return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const closeParen = stat.lastIndexOf(')');
    if (closeParen === -1) return null;
    const fields = stat.slice(closeParen + 2).trim().split(/\s+/);
    // Field 22 in /proc/<pid>/stat is starttime; index 19 after comm + space.
    return fields[19] || null;
  } catch {
    return null;
  }
}

async function acquireDaemonLock(file) {
  const procStartTime = readProcStartTime(process.pid);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const handle = await fsp.open(file, 'wx', 0o600);
      try {
        await handle.writeFile(
          JSON.stringify({
            pid: process.pid,
            startedAt: new Date().toISOString(),
            kind: 'daemon',
            ...(procStartTime ? { procStartTime } : {}),
          }),
          'utf8',
        );
      } finally {
        await handle.close();
      }
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let existing = null;
      try {
        existing = JSON.parse(await fsp.readFile(file, 'utf8'));
      } catch {
        // A malformed lock is treated as stale.
      }
      const existingPid = Number(existing?.pid);
      const startTimeMatches =
        !existing?.procStartTime ||
        readProcStartTime(existingPid) === null ||
        readProcStartTime(existingPid) === String(existing.procStartTime);
      if (existing && processAlive(existingPid) && startTimeMatches) {
        if (existing.kind === 'restore') {
          const restoreRunning = new Error('Vault restore is in progress.');
          restoreRunning.code = 'RESTORE_IN_PROGRESS';
          throw restoreRunning;
        }
        const alreadyRunning = new Error('DAEMON_ALREADY_RUNNING');
        alreadyRunning.code = 'DAEMON_ALREADY_RUNNING';
        throw alreadyRunning;
      }
      await fsp.unlink(file).catch(() => {});
    }
  }
  throw new Error('Could not acquire the daemon lock.');
}

async function writeDiscovery(file, info) {
  await atomicWrite(file, JSON.stringify(info, null, 2));
  await fsp.chmod(file, 0o600).catch(() => {});
}

/**
 * Starts the one local daemon that owns the unlocked vault key in memory.
 * Binds to 127.0.0.1 on an ephemeral port and publishes a 0600 discovery file
 * containing the port and the capability token used by the MCP client.
 *
 * The daemon key is independent of the browser session: it stays unlocked
 * until an explicit lock (`/api/lock`, the `lock_vault` MCP tool, the CLI, or
 * process exit). The browser's management session steps up again once
 * `uiIdleMs` has elapsed since the last verification, without touching the
 * daemon key.
 */
export async function startDaemon({
  dataDir = defaultDataDir(),
  port = 0,
  host = '127.0.0.1',
  uiIdleMs = resolveUiIdleMs(),
  unlockWindowMs = DEFAULT_UNLOCK_WINDOW_MS,
  unlockMaxFailures = DEFAULT_UNLOCK_MAX_FAILURES,
  unlockGlobalMaxFailures = DEFAULT_UNLOCK_GLOBAL_MAX_FAILURES,
  lockDrainMs = DEFAULT_LOCK_DRAIN_MS,
  revealWindowMs = REVEAL_WINDOW_MS,
  auditMaxBytes = DEFAULT_AUDIT_ROTATE_BYTES,
  scaffoldWindowMs = DEFAULT_SCAFFOLD_WINDOW_MS,
  scaffoldMaxRequests = DEFAULT_SCAFFOLD_MAX_REQUESTS,
  scaffoldGlobalMaxRequests = DEFAULT_SCAFFOLD_GLOBAL_MAX_REQUESTS,
} = {}) {
  if (host !== '127.0.0.1') {
    throw new Error('The Secrets daemon only binds to 127.0.0.1.');
  }
  if (!Number.isFinite(uiIdleMs) || uiIdleMs <= 0) {
    throw new Error('uiIdleMs must be a positive number.');
  }
  if (!Number.isFinite(unlockWindowMs) || unlockWindowMs <= 0) {
    throw new Error('unlockWindowMs must be a positive number.');
  }
  if (!Number.isInteger(unlockMaxFailures) || unlockMaxFailures < 1) {
    throw new Error('unlockMaxFailures must be a positive integer.');
  }
  if (!Number.isInteger(unlockGlobalMaxFailures) || unlockGlobalMaxFailures < 1) {
    throw new Error('unlockGlobalMaxFailures must be a positive integer.');
  }
  if (!Number.isFinite(lockDrainMs) || lockDrainMs < 0) {
    throw new Error('lockDrainMs must be zero or a positive number.');
  }
  if (!Number.isFinite(revealWindowMs) || revealWindowMs <= 0) {
    throw new Error('revealWindowMs must be a positive number.');
  }
  if (!Number.isInteger(auditMaxBytes) || auditMaxBytes < 1) {
    throw new Error('auditMaxBytes must be a positive integer.');
  }
  if (!Number.isFinite(scaffoldWindowMs) || scaffoldWindowMs <= 0) {
    throw new Error('scaffoldWindowMs must be a positive number.');
  }
  if (!Number.isInteger(scaffoldMaxRequests) || scaffoldMaxRequests < 1) {
    throw new Error('scaffoldMaxRequests must be a positive integer.');
  }
  if (!Number.isInteger(scaffoldGlobalMaxRequests) || scaffoldGlobalMaxRequests < 1) {
    throw new Error('scaffoldGlobalMaxRequests must be a positive integer.');
  }

  await ensureDataDir(dataDir);
  const vaultFile = vaultPathFor(dataDir);
  const discoveryFile = discoveryPath(dataDir);
  const lockFile = lockPathFor(dataDir);
  const auditFile = auditPath(dataDir);
  const auditBackupPath = path.join(path.dirname(auditFile), `${path.basename(auditFile)}.1`);

  /**
   * Audit files rotate to a single .1 generation once the current file
   * reaches the configured cap.
   */
  function maybeRotateAuditLog() {
    try {
      if (fs.statSync(auditFile).size >= auditMaxBytes) {
        fs.rmSync(auditBackupPath, { force: true });
        fs.renameSync(auditFile, auditBackupPath);
      }
    } catch {
      // Missing or unreadable log: nothing to rotate.
    }
  }

  async function readRecentAudit(limit) {
    const current = await readTailJsonLines(auditFile);
    let combined = current;
    if (combined.length < limit) {
      const previous = await readTailJsonLines(auditBackupPath);
      if (previous.length > 0) combined = previous.concat(current);
    }
    return combined.slice(-limit).reverse();
  }

  await acquireDaemonLock(lockFile);

  let vault = await Vault.load(vaultFile);
  watchVaultIntegrity(vault);
  let actualPort = null;
  let baseOrigin = null;
  const mcpToken = randomToken(32);
  const sessions = new Map();
  const unlockFailures = [];
  const scaffoldRequestsByAgent = new Map();
  const scaffoldRequestsGlobal = [];
  const inFlight = new Set();
  let unlockBusy = false;
  let rotationBusy = false;
  let daemonLockGeneration = 0;
  let locking = false;
  let lockReason = null;
  let lockDeadlineAt = 0;

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((error) => sendError(res, error));
  });
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 5000;
  server.on('clientError', (_error, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  });

  function audit(event, details = {}) {
    // Callers must pass metadata only: never secret values or credentials.
    maybeRotateAuditLog();
    const line = `${JSON.stringify({ ts: new Date().toISOString(), event, ...details })}\n`;
    fsp.appendFile(auditFile, line, { mode: 0o600 }).catch(() => {});
  }

  /**
   * GCM authentication failures already wipe the master key inside Vault.
   * Record the event (metadata only) so the failure is visible in audit.log.
   */
  function watchVaultIntegrity(instance) {
    if (!instance) return;
    instance.onIntegrityFailure = (details) => {
      audit('vault_integrity_failure', {
        secretId: details?.secretId ?? null,
        name: details?.name ?? null,
        projectId: details?.projectId ?? null,
      });
    };
  }

  function stepUpRequired(session) {
    if (!session?.stepUpAt) return true;
    return Date.now() - session.stepUpAt > uiIdleMs;
  }

  /**
   * Step-up tokens live only in the owning browser session's memory. They are
   * high-entropy, single-use, purpose-bound, and never written to disk or audit.
   */
  function pruneStepUpTokens(session) {
    const now = Date.now();
    for (const [token, entry] of session.revealTokens) {
      if (!entry || !Number.isFinite(entry.expiresAt) || entry.expiresAt <= now) {
        session.revealTokens.delete(token);
      }
    }
  }

  function issueStepUpToken(session, purpose) {
    pruneStepUpTokens(session);
    while (session.revealTokens.size >= MAX_PENDING_STEP_UP_TOKENS) {
      const oldest = session.revealTokens.keys().next().value;
      session.revealTokens.delete(oldest);
    }
    const stepUpToken = generateStepUpToken();
    const expiresAt = Date.now() + revealWindowMs;
    session.revealTokens.set(stepUpToken, { purpose, expiresAt });
    return { stepUpToken, expiresAt };
  }

  /**
   * Deletes the token synchronously before validating it, so even a failed
   * attempt can never be retried with the same value.
   */
  function consumeStepUpToken(session, token, purpose) {
    const entry = session.revealTokens.get(token);
    if (!entry) return null;
    session.revealTokens.delete(token);
    if (entry.purpose !== purpose) return null;
    if (!Number.isFinite(entry.expiresAt) || entry.expiresAt <= Date.now()) return null;
    return entry;
  }

  function clearAllStepUpTokens({ clearStepUp = false } = {}) {
    for (const session of sessions.values()) {
      session.revealTokens.clear();
      if (clearStepUp) {
        session.stepUpAt = null;
        session.lockGeneration += 1;
      }
    }
  }

  function finishLock(reason) {
    daemonLockGeneration += 1;
    clearAllStepUpTokens({ clearStepUp: true });
    const wasUnlocked = Boolean(vault?.isUnlocked);
    vault?.lock();
    locking = false;
    lockReason = null;
    lockDeadlineAt = 0;
    if (wasUnlocked) audit('vault_lock', { reason });
  }

  /**
   * Explicit lock. If a decrypting MCP call is in flight the daemon enters a
   * bounded LOCKING drain; the operation completes and then the key is wiped.
   */
  function requestLock(reason) {
    // Always advance the lock generation (even if already locked or draining)
    // so any concurrent unlock or step-up in flight fails closed.
    daemonLockGeneration += 1;
    vault?.bumpLockGeneration();
    // A lock request invalidates every outstanding reveal token and UI step-up
    // immediately, even if the key wipe itself is deferred behind an in-flight call.
    clearAllStepUpTokens({ clearStepUp: true });
    if (!vault?.isUnlocked) {
      locking = false;
      return { ok: true, locked: true, deferred: false };
    }
    if (locking) return { ok: true, locked: false, deferred: true };
    if (inFlight.size > 0) {
      locking = true;
      lockReason = reason;
      lockDeadlineAt = Date.now() + lockDrainMs;
      audit('vault_lock_deferred', { reason, inFlight: inFlight.size });
      return { ok: true, locked: false, deferred: true };
    }
    finishLock(reason);
    return { ok: true, locked: true, deferred: false };
  }

  function withInFlight(fn) {
    if (locking) {
      throw codedError(
        423,
        'The vault is locking. Retry after the current operation drains.',
        'LOCKING',
      );
    }
    const token = Symbol('in-flight');
    inFlight.add(token);
    return Promise.resolve()
      .then(fn)
      .finally(() => {
        inFlight.delete(token);
        if (locking && inFlight.size === 0) finishLock(lockReason || 'drain');
      });
  }

  function ensureSession(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const now = Date.now();
    let sid = cookies.secrets_sid;
    let session = sid ? sessions.get(sid) : null;

    if (session && now - session.lastSeen > SESSION_TTL_MS) {
      sessions.delete(sid);
      session = null;
    }

    if (!session) {
      sid = randomToken(32);
      session = {
        csrf: randomToken(32),
        createdAt: now,
        lastSeen: now,
        stepUpAt: null,
        lockGeneration: 0,
        revealTokens: new Map(),
        failures: [],
      };
      sessions.set(sid, session);
      res.setHeader(
        'Set-Cookie',
        `secrets_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400`,
      );
    }
    session.lastSeen = now;

    if (sessions.size > 80) {
      const sorted = [...sessions.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen);
      for (let i = 0; i < sorted.length - 60; i += 1) sessions.delete(sorted[i][0]);
    }
    return { sid, session };
  }

  function requireSession(req) {
    const sid = parseCookies(req.headers.cookie).secrets_sid;
    const session = sid ? sessions.get(sid) : null;
    if (!session) {
      throw codedError(401, 'Session required. Reload the page.', 'SESSION_REQUIRED');
    }
    session.lastSeen = Date.now();
    return session;
  }

  function requireSameOrigin(req) {
    const origin = req.headers.origin;
    if (origin && origin !== baseOrigin) {
      throw new HttpError(403, 'Invalid request origin.');
    }
    const fetchSite = req.headers['sec-fetch-site'];
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
      throw new HttpError(403, 'Cross-site requests are not allowed.');
    }
  }

  function requireCsrf(req, session) {
    const token = req.headers['x-csrf-token'];
    if (typeof token !== 'string' || !constantTimeEqual(token, session.csrf)) {
      throw new HttpError(403, 'Invalid CSRF token.');
    }
  }

  function requireMcpAuth(req) {
    const authorization = String(req.headers.authorization || '');
    const match = /^Bearer (.+)$/.exec(authorization);
    if (!match || !constantTimeEqual(match[1], mcpToken)) {
      throw new HttpError(401, 'Invalid MCP token.');
    }
  }

  function requireVault() {
    if (!vault) {
      throw new HttpError(
        409,
        'No vault has been created yet. Run `Secrets` in a terminal to create and unlock one.',
      );
    }
    return vault;
  }

  /** The human surface re-authenticates after uiIdleMs from the last verification; the daemon key is untouched. */
  function requireManage(session) {
    requireVault();
    if (!vault.isUnlocked) {
      throw codedError(401, 'Vault is locked. Unlock it to continue.', 'LOCKED');
    }
    if (stepUpRequired(session)) {
      throw codedError(
        401,
        'Your session needs re-authentication. Enter your credential to continue.',
        'STEP_UP_REQUIRED',
      );
    }
  }

  function requireAgent(req) {
    const current = requireVault();
    const header = req.headers['x-secrets-agent'];
    if (typeof header !== 'string' || header.length === 0) {
      throw codedError(
        401,
        'An agent token is required. Create one in the Secrets UI (Agents) and set SECRETS_AGENT_TOKEN.',
        'AGENT_UNAUTHORIZED',
      );
    }
    const agent = current.authorizeAgentToken(header);
    current.markAgentUsed(agent.id);
    return agent;
  }

  function pruneFailures(list) {
    const cutoff = Date.now() - unlockWindowMs;
    while (list.length > 0 && list[0] < cutoff) list.shift();
  }

  function checkRateLimit(session) {
    pruneFailures(unlockFailures);
    pruneFailures(session.failures);
    if (session.failures.length >= unlockMaxFailures) {
      const retry = Math.max(
        1,
        Math.ceil((session.failures[0] + unlockWindowMs - Date.now()) / 1000),
      );
      throw new HttpError(429, 'Too many attempts. Wait and try again.', {
        'Retry-After': String(retry),
      });
    }
    if (unlockFailures.length >= unlockGlobalMaxFailures) {
      const retry = Math.max(
        1,
        Math.ceil((unlockFailures[0] + unlockWindowMs - Date.now()) / 1000),
      );
      throw new HttpError(429, 'Too many attempts. Wait and try again.', {
        'Retry-After': String(retry),
      });
    }
  }

  function checkScaffoldRateLimit(agentId) {
    const now = Date.now();
    const cutoff = now - scaffoldWindowMs;
    while (scaffoldRequestsGlobal.length > 0 && scaffoldRequestsGlobal[0] < cutoff) {
      scaffoldRequestsGlobal.shift();
    }
    let agentHits = scaffoldRequestsByAgent.get(agentId);
    if (!agentHits) {
      agentHits = [];
      scaffoldRequestsByAgent.set(agentId, agentHits);
    }
    while (agentHits.length > 0 && agentHits[0] < cutoff) {
      agentHits.shift();
    }
    if (agentHits.length >= scaffoldMaxRequests) {
      const retry = Math.max(1, Math.ceil((agentHits[0] + scaffoldWindowMs - now) / 1000));
      throw new HttpError(429, 'Too many scaffold requests. Wait and try again.', {
        'Retry-After': String(retry),
      });
    }
    if (scaffoldRequestsGlobal.length >= scaffoldGlobalMaxRequests) {
      const retry = Math.max(
        1,
        Math.ceil((scaffoldRequestsGlobal[0] + scaffoldWindowMs - now) / 1000),
      );
      throw new HttpError(429, 'Too many scaffold requests. Wait and try again.', {
        'Retry-After': String(retry),
      });
    }
    agentHits.push(now);
    scaffoldRequestsGlobal.push(now);
  }

  async function authenticate(session, { method, credential, mode }) {
    checkRateLimit(session);
    if (unlockBusy) {
      throw new HttpError(429, 'Another authentication attempt is in progress.', {
        'Retry-After': '1',
      });
    }
    if (!vault) throw new HttpError(409, 'No vault has been created yet.');
    if (typeof method !== 'string' || typeof credential !== 'string') {
      throw new HttpError(400, 'Unlock method and credential are required.');
    }
    if (credential.length > 4096) {
      throw new HttpError(400, 'Credential is too long.');
    }

    const startDaemonLockGen = daemonLockGeneration;
    const startVaultLockGen = vault.lockGeneration;
    const startSessionLockGen = session.lockGeneration;
    unlockBusy = true;
    try {
      if (mode === 'unlock') {
        if (vault.isUnlocked) {
          await vault.verifyCredential({ method, credential });
        } else {
          await vault.unlock({ method, credential });
        }
      } else {
        if (!vault.isUnlocked) {
          throw codedError(401, 'Vault is locked. Unlock it to continue.', 'LOCKED');
        }
        await vault.verifyCredential({ method, credential });
      }
      if (
        daemonLockGeneration !== startDaemonLockGen ||
        vault.lockGeneration !== startVaultLockGen ||
        session.lockGeneration !== startSessionLockGen ||
        locking ||
        !vault.isUnlocked
      ) {
        if (mode === 'unlock' && daemonLockGeneration !== startDaemonLockGen && vault.isUnlocked) {
          vault.lock();
        }
        throw codedError(401, 'Vault is locked. Unlock it to continue.', 'LOCKED');
      }
      session.stepUpAt = Date.now();
      session.failures.length = 0;
      unlockFailures.length = 0;
      const migration = vault.takeMigrationInfo();
      if (migration) {
        audit('vault_migrate', { backup: path.basename(migration.backupPath) });
      }
      return true;
    } catch (error) {
      if (error instanceof VaultError && error.code === 'BAD_CREDENTIAL') {
        const at = Date.now();
        session.failures.push(at);
        unlockFailures.push(at);
        audit(mode === 'unlock' ? 'vault_unlock_failed' : 'ui_step_up_failed', { method });
        throw new HttpError(
          401,
          mode === 'unlock' ? 'Unable to unlock the vault.' : 'Unable to verify that credential.',
        );
      }
      if (error instanceof VaultError && error.code === 'CORRUPT') {
        audit('vault_integrity_failure', { method });
      }
      throw error;
    } finally {
      unlockBusy = false;
    }
  }

  function sessionPayload(session) {
    const exists = Boolean(vault);
    const unlocked = Boolean(vault?.isUnlocked);
    const needsStepUp = stepUpRequired(session);
    return {
      exists,
      locked: !unlocked,
      csrfToken: session.csrf,
      methods: vault ? vault.configuredMethods() : [],
      service: 'secrets-vault',
      version: PACKAGE_VERSION,
      uiIdleMs,
      stepUpRequired: needsStepUp,
      revealWindowMs,
      inFlight: inFlight.size,
      locking,
    };
  }

  async function handleBrowserApi(req, res, url) {
    const { pathname } = url;

    if (pathname === '/api/health') {
      if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
      return sendJson(res, 200, { ok: true, service: 'secrets-vault' });
    }

    if (pathname === '/api/session') {
      if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
      requireSameOrigin(req);
      const { session } = ensureSession(req, res);
      return sendJson(res, 200, sessionPayload(session));
    }

    requireSameOrigin(req);

    if (pathname === '/api/setup') {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);
      const body = await readJson(req);
      if (vault) throw new HttpError(409, 'A vault already exists.');

      const method = body.method;
      if (method !== 'passphrase' && method !== 'keycode') {
        throw new HttpError(400, 'Choose passphrase or keycode.');
      }
      let created;
      if (method === 'passphrase') {
        created = await Vault.create(vaultFile, {
          passphrase: body.passphrase,
          keyCode: Boolean(body.withRecoveryKey),
        });
      } else {
        created = await Vault.create(vaultFile, { passphrase: null, keyCode: true });
      }
      vault = created.vault;
      watchVaultIntegrity(vault);
      session.stepUpAt = Date.now();
      audit('vault_create', { methods: vault.configuredMethods() });
      return sendJson(res, 200, {
        ok: true,
        keyCode: created.keyCode,
        csrfToken: session.csrf,
        methods: vault.configuredMethods(),
        uiIdleMs,
      });
    }

    if (pathname === '/api/unlock') {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);
      const body = await readJson(req);
      await authenticate(session, {
        method: body.method,
        credential: body.credential,
        mode: 'unlock',
      });
      audit('vault_unlock', { method: body.method });
      return sendJson(res, 200, { ok: true, locked: false, uiIdleMs });
    }

    if (pathname === '/api/step-up') {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);
      const body = await readJson(req);
      const purpose = body.purpose === undefined ? 'manage' : body.purpose;
      if (purpose !== 'manage' && purpose !== 'reveal') {
        throw new HttpError(400, 'purpose must be "manage" or "reveal".');
      }
      const startDaemonLockGen = daemonLockGeneration;
      const startSessionLockGen = session.lockGeneration;
      await authenticate(session, {
        method: body.method,
        credential: body.credential,
        mode: 'verify',
      });
      if (
        daemonLockGeneration !== startDaemonLockGen ||
        session.lockGeneration !== startSessionLockGen ||
        locking ||
        !vault?.isUnlocked
      ) {
        throw codedError(401, 'Vault is locked. Unlock it to continue.', 'LOCKED');
      }
      const issued = issueStepUpToken(session, purpose);
      const expiresAt = new Date(issued.expiresAt).toISOString();
      audit('ui_step_up', { method: body.method, purpose });
      if (purpose === 'reveal') {
        return sendJson(res, 200, {
          ok: true,
          stepUpToken: issued.stepUpToken,
          expiresAt,
        });
      }
      return sendJson(res, 200, {
        ok: true,
        ...sessionPayload(session),
        stepUpToken: issued.stepUpToken,
        expiresAt,
      });
    }

    if (pathname === '/api/session/lock') {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);
      session.lockGeneration += 1;
      session.stepUpAt = null;
      session.revealTokens.clear();
      audit('ui_session_lock');
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/lock') {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);
      // No pending reveal token may outlive a vault lock, even if the request
      // is otherwise refused.
      clearAllStepUpTokens();
      requireManage(session);
      const result = requestLock('manual');
      return sendJson(res, 200, { ok: true, locked: result.locked, deferred: result.deferred });
    }

    // Browser-only reveal. It intentionally sits in handleBrowserApi and never
    // in handleMcpApi, so no MCP route can reach a plaintext value.
    const revealMatch = /^\/api\/secrets\/([0-9a-f-]{36})\/reveal$/.exec(pathname);
    if (revealMatch) {
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
      const session = requireSession(req);
      requireCsrf(req, session);

      const token = req.headers['x-step-up-token'];
      if (typeof token !== 'string' || token.length === 0) {
        throw codedError(
          401,
          'A step-up token is required to reveal a secret. Confirm your credential first.',
          'STEP_UP_REQUIRED',
        );
      }

      // Consume synchronously before decrypting: one token, one reveal.
      const entry = consumeStepUpToken(session, token, 'reveal');
      if (!entry) {
        throw codedError(
          403,
          'The step-up token is invalid, expired, or was already used. Confirm your credential again.',
          'STEP_UP_INVALID',
        );
      }

      const current = requireVault();
      const revealed = current.revealSecretById(revealMatch[1]);
      audit('secret_reveal', {
        id: revealed.id,
        name: revealed.name,
        projectId: revealed.projectId,
      });
      return sendJson(
        res,
        200,
        {
          name: revealed.name,
          projectId: revealed.projectId,
          value: revealed.value,
          expiresAt: new Date(entry.expiresAt).toISOString(),
        },
        { 'Cache-Control': 'no-store' },
      );
    }

    const session = requireSession(req);
    requireManage(session);

    if (pathname === '/api/vault') {
      if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
      return sendJson(res, 200, {
        projects: vault.listProjects(),
        secrets: vault.listSecrets(),
        agents: vault.listAgents(),
        methods: vault.configuredMethods(),
        posture: {
          schemaVersion: 2,
          cipher: 'AES-256-GCM',
          metaMac: 'HMAC-SHA256',
          metaAuthenticated: true,
          keyStorage: 'daemon-ram-only',
        },
        uiIdleMs,
        inFlight: inFlight.size,
        locking,
      });
    }

    if (pathname === '/api/agents') {
      if (req.method === 'GET') {
        return sendJson(res, 200, { agents: vault.listAgents() });
      }
    }

    if (pathname === '/api/audit') {
      if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
      const rawLimit = url.searchParams.get('limit');
      let limit = AUDIT_DEFAULT_LIMIT;
      if (rawLimit !== null && rawLimit !== '') {
        if (!/^\d+$/.test(rawLimit) || Number(rawLimit) < 1) {
          throw new HttpError(400, 'limit must be a positive integer.');
        }
        limit = Math.min(AUDIT_MAX_LIMIT, Number(rawLimit));
      }
      const events = await readRecentAudit(limit);
      return sendJson(res, 200, { events }, { 'Cache-Control': 'no-store' });
    }

    if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
    requireCsrf(req, session);
    const body = await readJson(req);

    if (pathname === '/api/rotate') {
      if (rotationBusy) {
        throw new HttpError(
          409,
          'A credential rotation is already in progress. Wait and try again.',
          { 'Retry-After': '1' },
          { code: 'ROTATION_IN_PROGRESS' },
        );
      }
      const rotateMasterKey = body.rotateMasterKey ?? false;
      rotationBusy = true;
      try {
        return await withInFlight(async () => {
          const result = await vault.rotateCredential({
            current: body.current,
            next: body.next,
            rotateMasterKey,
            secondary: body.secondary,
          });
          // Method names and flags only: never credentials, key codes, or tokens.
          audit('credential_rotate', {
            from: body.current?.method,
            to: body.next?.method,
            rotateMasterKey,
            ...(result.secondaryDropped ? { secondaryDropped: true } : {}),
          });
          return sendJson(res, 200, result);
        });
      } finally {
        rotationBusy = false;
      }
    }

    if (pathname === '/api/projects') {
      const project = await vault.createProject(body.name);
      audit('project_create', { project: project.name });
      return sendJson(res, 200, { project });
    }

    let match = /^\/api\/projects\/([0-9a-f-]{36})\/rename$/.exec(pathname);
    if (match) {
      const existing = vault.listProjects().find((project) => project.id === match[1]);
      const project = await vault.renameProject(match[1], body.name);
      audit('project_rename', { project: existing?.name, newName: project.name });
      return sendJson(res, 200, { project });
    }

    match = /^\/api\/projects\/([0-9a-f-]{36})\/delete$/.exec(pathname);
    if (match) {
      const existing = vault.listProjects().find((project) => project.id === match[1]);
      const result = await vault.deleteProject(match[1], { onCollision: body.onCollision });
      audit('project_delete', {
        project: existing?.name,
        movedSecrets: result.movedSecrets,
        renamed: result.renamed,
      });
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/secrets') {
      const secret = await vault.createSecret({
        name: body.name,
        value: body.value,
        projectId: body.projectId ?? null,
        allowedOrigins: body.allowedOrigins,
      });
      audit('secret_create', { name: secret.name, projectId: secret.projectId });
      return sendJson(res, 200, { secret });
    }

    match = /^\/api\/secrets\/([0-9a-f-]{36})\/(update|delete)$/.exec(pathname);
    if (match) {
      const [, id, action] = match;
      if (action === 'update') {
        const before = vault.listSecrets().find((item) => item.id === id);
        const secret = await vault.updateSecret(id, {
          name: body.name,
          value: body.value,
          projectId: body.projectId,
          allowedOrigins: body.allowedOrigins,
        });
        audit('secret_update', {
          name: secret.name,
          projectId: secret.projectId,
          ...(before?.status === 'pending' && secret.status === 'ready' ? { promoted: true } : {}),
        });
        return sendJson(res, 200, { secret });
      }
      const existing = vault.listSecrets().find((secret) => secret.id === id);
      const result = await vault.deleteSecret(id);
      audit('secret_delete', { name: existing?.name, projectId: existing?.projectId });
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/agents') {
      const result = await vault.createAgent({ name: body.name, projects: body.projects });
      audit('agent_create', { agent: result.agent.name });
      return sendJson(res, 200, result);
    }

    match = /^\/api\/agents\/([0-9a-f-]{36})\/(update|revoke|delete)$/.exec(pathname);
    if (match) {
      const [, id, action] = match;
      if (action === 'update') {
        const agent = await vault.updateAgentProjects(id, body.projects);
        audit('agent_update', { agent: agent.name });
        return sendJson(res, 200, { agent });
      }
      if (action === 'revoke') {
        const agent = await vault.revokeAgent(id);
        audit('agent_revoke', { agent: agent.name });
        return sendJson(res, 200, { agent });
      }
      const existing = vault.listAgents().find((agent) => agent.id === id);
      const result = await vault.deleteAgent(id);
      audit('agent_delete', { agent: existing?.name });
      return sendJson(res, 200, result);
    }

    throw new HttpError(404, 'Not found.');
  }

  async function handleMcpApi(req, res, url) {
    requireMcpAuth(req);
    const { pathname } = url;

    if (pathname === '/mcp-api/status') {
      if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
      const unlocked = Boolean(vault?.isUnlocked);
      let agentInfo = null;
      const header = req.headers['x-secrets-agent'];
      if (unlocked && typeof header === 'string' && header.length > 0) {
        try {
          const agent = vault.authorizeAgentToken(header);
          vault.markAgentUsed(agent.id);
          agentInfo = {
            name: agent.name,
            projects: [...agent.projects],
            lastUsedAt: vault.usage.agents[agent.id] ?? null,
          };
        } catch {
          // Status is informational; an invalid optional token does not fail it.
        }
      }
      return sendJson(res, 200, {
        version: PACKAGE_VERSION,
        host,
        port: actualPort,
        url: baseOrigin,
        vaultExists: Boolean(vault),
        locked: !unlocked,
        methods: vault ? vault.configuredMethods() : [],
        projects: unlocked ? vault.listProjects().map((project) => project.name) : [],
        uiIdleMs,
        inFlight: inFlight.size,
        locking,
        ...(agentInfo ? { agent: agentInfo } : {}),
      });
    }

    if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
    const body = await readJson(req);

    if (pathname === '/mcp-api/lock') {
      const result = requestLock('mcp');
      return sendJson(res, 200, { ok: true, locked: result.locked, deferred: result.deferred });
    }

    requireVault();

    if (pathname === '/mcp-api/list') {
      const agent = requireAgent(req);
      vault.assertAgentProject(agent, body.project);
      const listing = vault.listForAgent(body.project);
      audit('mcp_list', { project: listing.project, agent: agent.name });
      return sendJson(res, 200, listing);
    }

    if (pathname === '/mcp-api/scaffold') {
      if (locking) {
        throw codedError(
          423,
          'The vault is locking. Retry after the current operation drains.',
          'LOCKING',
        );
      }
      const agent = requireAgent(req);
      checkScaffoldRateLimit(agent.id);
      for (const key of Object.keys(body)) {
        if (!ALLOWED_SCAFFOLD_KEYS.has(key)) {
          throw new HttpError(
            400,
            'Scaffold requests accept only project, name, allowedOrigins, and note; secret values are forbidden.',
          );
        }
      }
      if (
        typeof body.project !== 'string' ||
        body.project.trim().length === 0 ||
        Vault._isGlobalScope(body.project.trim().toLowerCase())
      ) {
        throw codedError(
          403,
          'Scaffolding into Global scope is not allowed. Specify an approved project.',
          'PROJECT_NOT_ALLOWED',
        );
      }
      const { project } = vault.assertAgentProject(agent, body.project);
      return withInFlight(async () => {
        const result = await vault.scaffoldSecret({
          name: body.name,
          projectName: project.name,
          allowedOrigins: body.allowedOrigins,
          requestedBy: agent.name,
          requestNote: body.note,
        });
        audit('mcp_scaffold', {
          project: project.name,
          name: result.secret.name,
          originCount: result.secret.allowedOrigins.length,
          agent: agent.name,
        });
        return sendJson(res, 200, { ok: true, project: result.project, secret: result.secret });
      });
    }

    if (pathname === '/mcp-api/use') {
      if (locking) {
        throw codedError(
          423,
          'The vault is locking. Retry after the current operation drains.',
          'LOCKING',
        );
      }
      const agent = requireAgent(req);
      const { project: agentProject } = vault.assertAgentProject(agent, body.project);
      return withInFlight(async () => {
        const startedAt = Date.now();
        let target = null;
        let spec = null;
        let resolved = null;
        let result;
        try {
          target = validateOutboundUrl(body.url);
          spec = prepareSecretRequestSpec(body);
          resolved = vault.resolveManyForUse(body.project, spec.uniqueSecretNames, target.origin);
          result = await performSecretRequest({
            url: target.toString(),
            method: body.method,
            headers: body.headers,
            body: body.body,
            bodyTemplate: body.bodyTemplate,
            bodySecrets: spec.hasBodyTemplate
              ? spec.bodySecrets.map((entry) => ({
                  placeholder: entry.placeholder,
                  value: resolved.values.get(entry.name),
                  valuePrefix: entry.valuePrefix,
                }))
              : undefined,
            secretHeaderName: spec.hasHeaderSecret ? body.headerName : null,
            secretValue: spec.hasHeaderSecret ? resolved.values.get(spec.headerSecretName) : null,
            valuePrefix: spec.hasHeaderSecret ? body.valuePrefix : undefined,
            timeoutMs: body.timeoutMs,
          });
        } catch (error) {
          // A failure anywhere in validation, resolution, or the request is
          // audited with metadata only. Never include any secret or body.
          const fallbackNames = [];
          if (typeof body.name === 'string' && body.name) fallbackNames.push(body.name);
          if (Array.isArray(body.secrets)) {
            for (const item of body.secrets.slice(0, 16)) {
              if (typeof item?.name === 'string' && item.name && !fallbackNames.includes(item.name)) {
                fallbackNames.push(item.name);
              }
            }
          }
          const auditNames = spec?.uniqueSecretNames ?? fallbackNames;
          audit('mcp_use_failed', {
            project: resolved?.project?.name ?? agentProject?.name ?? null,
            name: auditNames[0] ?? null,
            ...(spec?.hasBodyTemplate || auditNames.length > 1
              ? { secretNames: auditNames, secretCount: auditNames.length }
              : {}),
            origin: target?.origin ?? null,
            durationMs: Date.now() - startedAt,
            agent: agent.name,
            code: typeof error?.code === 'string' ? error.code : 'REQUEST_FAILED',
          });
          throw error;
        } finally {
          resolved?.values?.clear();
        }
        audit('mcp_use', {
          project: resolved.project?.name ?? null,
          name: spec.uniqueSecretNames[0] ?? null,
          ...(spec.hasBodyTemplate || spec.uniqueSecretNames.length > 1
            ? { secretNames: spec.uniqueSecretNames, secretCount: spec.uniqueSecretNames.length }
            : {}),
          origin: target.origin,
          status: result.status,
          durationMs: Date.now() - startedAt,
          agent: agent.name,
        });
        return sendJson(res, 200, result);
      });
    }

    if (pathname === '/mcp-api/git-clone') {
      if (locking) {
        throw codedError(
          423,
          'The vault is locking. Retry after the current operation drains.',
          'LOCKING',
        );
      }
      const agent = requireAgent(req);
      vault.assertAgentProject(agent, body.project);
      return withInFlight(async () => {
        const target = validateOutboundUrl(body.repo_url);
        const resolved = vault.resolveForUse(body.project, body.name, target.origin);
        audit('mcp_git_clone', {
          project: resolved.project?.name ?? null,
          name: resolved.name,
          origin: target.origin,
          agent: agent.name,
        });
        try {
          const result = await gitClone({
            repoUrl: target.toString(),
            destination: body.destination,
            secretValue: resolved.value,
            username: body.username,
            branch: body.branch,
            depth: body.depth,
            dataDir,
            appRoot: APP_ROOT,
          });
          audit('mcp_git_clone_ok', {
            project: resolved.project?.name ?? null,
            name: resolved.name,
            origin: target.origin,
            agent: agent.name,
          });
          return sendJson(res, 200, result);
        } catch (error) {
          if (error instanceof GitError) {
            audit('mcp_git_clone_failed', {
              project: resolved.project?.name ?? null,
              name: resolved.name,
              origin: target.origin,
              agent: agent.name,
            });
            if (error.code === 'GIT_REMOTE_BLOCKED') {
              throw new HttpError(400, error.message, {}, { code: 'GIT_REMOTE_BLOCKED' });
            }
            throw new HttpError(400, error.message);
          }
          throw error;
        }
      });
    }

    throw new HttpError(404, 'Not found.');
  }

  async function serveStatic(req, res, url) {
    if (req.method !== 'GET') throw new HttpError(405, 'Method not allowed.');
    if (url.pathname === '/favicon.ico') {
      res.writeHead(204, securityHeaders());
      res.end();
      return;
    }
    const staticFiles = new Map([
      ['/', ['index.html', 'text/html; charset=utf-8']],
      ['/index.html', ['index.html', 'text/html; charset=utf-8']],
      ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
      ['/lib.js', ['lib.js', 'text/javascript; charset=utf-8']],
      ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
      ['/assets/basevault-logo.png', ['assets/basevault-logo.png', 'image/png']],
      [
        '/fonts/inter-latin-wght-normal.woff2',
        ['fonts/inter-latin-wght-normal.woff2', 'font/woff2'],
      ],
      [
        '/fonts/montserrat-latin-wght-normal.woff2',
        ['fonts/montserrat-latin-wght-normal.woff2', 'font/woff2'],
      ],
      [
        '/fonts/fira-code-latin-wght-normal.woff2',
        ['fonts/fira-code-latin-wght-normal.woff2', 'font/woff2'],
      ],
    ]);
    const entry = staticFiles.get(url.pathname);
    if (!entry) {
      sendText(res, 404, 'Not found');
      return;
    }
    let contents;
    try {
      contents = await fsp.readFile(path.join(PUBLIC_DIR, entry[0]));
    } catch {
      sendText(res, 404, 'Not found');
      return;
    }
    res.writeHead(200, {
      ...securityHeaders(),
      'Content-Type': entry[1],
      'Content-Length': contents.length,
    });
    res.end(contents);
  }

  async function handleRequest(req, res) {
    const expectedHost = `127.0.0.1:${actualPort}`;
    if (req.headers.host !== expectedHost) {
      throw new HttpError(403, 'Invalid Host header.');
    }

    let url;
    try {
      url = new URL(req.url || '/', baseOrigin);
    } catch {
      throw new HttpError(400, 'Bad request URL.');
    }

    if (url.pathname.startsWith('/mcp-api/')) {
      return handleMcpApi(req, res, url);
    }
    if (url.pathname.startsWith('/api/')) {
      return handleBrowserApi(req, res, url);
    }
    return serveStatic(req, res, url);
  }

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  actualPort = server.address().port;
  baseOrigin = `http://127.0.0.1:${actualPort}`;

  const procStartTime = readProcStartTime(process.pid);
  const discovery = {
    service: 'secrets-vault',
    pid: process.pid,
    port: actualPort,
    token: mcpToken,
    startedAt: new Date().toISOString(),
    vaultPath: vaultFile,
    ...(procStartTime ? { procStartTime } : {}),
  };
  await writeDiscovery(discoveryFile, discovery);
  audit('daemon_start', { port: actualPort });

  const drainTimer = setInterval(() => {
    if (!locking) return;
    if (inFlight.size === 0) {
      finishLock(lockReason || 'drain');
      return;
    }
    if (lockDeadlineAt > 0 && Date.now() > lockDeadlineAt) {
      audit('vault_lock_forced', { reason: lockReason, inFlight: inFlight.size });
      finishLock(lockReason || 'forced');
    }
  }, 500);
  drainTimer.unref?.();

  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    clearInterval(drainTimer);
    vault?.lock();
    await vault?.flushUsage?.().catch(() => {});
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));

    const published = await readDiscoveryFile(discoveryFile);
    if (published && published.token === mcpToken) {
      await fsp.unlink(discoveryFile).catch(() => {});
    }
    try {
      const lock = JSON.parse(await fsp.readFile(lockFile, 'utf8'));
      if (Number(lock.pid) === process.pid) await fsp.unlink(lockFile).catch(() => {});
    } catch {
      // Ignore a missing or malformed lock during shutdown.
    }
    audit('daemon_stop');
  }

  return {
    server,
    port: actualPort,
    host,
    url: baseOrigin,
    token: mcpToken,
    // The vault instance is replaced at setup, so expose the live reference.
    get vault() {
      return vault;
    },
    dataDir,
    close,
  };
}
