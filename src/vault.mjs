import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import {
  PASSPHRASE_KDF,
  assertSupportedKdf,
  computeMetaMac,
  constantTimeEqual,
  createMasterKey,
  decrypt,
  deriveKeyCodeKey,
  deriveMetaKey,
  derivePassphraseKey,
  encrypt,
  generateAgentToken,
  generateKeyCode,
  generateSalt,
  hashToken,
  parseAgentToken,
  unwrapMasterKey,
  validateKeyCodeInput,
  verifyMetaMac,
  wipe,
  wrapMasterKey,
} from './crypto.mjs';
import { atomicWrite, fsyncDir } from './fsutil.mjs';
import { usagePath } from './paths.mjs';

const VAULT_VERSION = 2;
const SUPPORTED_VERSIONS = new Set([1, 2]);
const MAX_SECRET_VALUE_BYTES = 256 * 1024;
const SECRET_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TOKEN_ID_PATTERN = /^[0-9a-f]{16}$/;
const USAGE_FLUSH_MS = 60 * 1000;
const MAX_REQUEST_SECRETS = 16;
const MAX_REQUEST_BY_CHARS = 64;
const MAX_REQUEST_NOTE_CHARS = 200;
const MAX_PENDING_PER_PROJECT = 50;
const MAX_PENDING_PER_VAULT = 200;

export class VaultError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
    this.details = details;
  }
}

function nowIso() {
  return new Date().toISOString();
}

function isUuid(value) {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

function isIso(value) {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function validatePassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < 12) {
    throw new VaultError('VALIDATION', 'Passphrase must be at least 12 characters.');
  }
  if (passphrase.length > 4096) {
    throw new VaultError('VALIDATION', 'Passphrase is too long.');
  }
  return passphrase;
}

/**
 * A malformed key code (for example one containing `U`, which is excluded from
 * the Crockford alphabet) is an input error, not a wrong credential. Surface it
 * as VALIDATION so the user gets an actionable message instead of silently
 * failing the unlock.
 */
function validateKeyCodeOrThrow(credential) {
  try {
    validateKeyCodeInput(credential);
  } catch (error) {
    if (error && error.code === 'VALIDATION') {
      throw new VaultError('VALIDATION', error.message);
    }
    throw error;
  }
}

function passphraseKdfRecord(salt) {
  return {
    type: PASSPHRASE_KDF.type,
    salt: salt.toString('base64'),
    N: PASSPHRASE_KDF.N,
    r: PASSPHRASE_KDF.r,
    p: PASSPHRASE_KDF.p,
    keylen: PASSPHRASE_KDF.keylen,
  };
}

function keycodeKdfRecord(salt) {
  return { type: 'hkdf-sha256', salt: salt.toString('base64') };
}

function validateSecretName(name) {
  if (typeof name !== 'string') {
    throw new VaultError('VALIDATION', 'Secret name is required.');
  }
  const trimmed = name.trim();
  if (!SECRET_NAME_PATTERN.test(trimmed)) {
    throw new VaultError(
      'VALIDATION',
      'Secret names must be 1-128 characters: letters, digits, dot, underscore, or hyphen, starting with a letter or digit.',
    );
  }
  return trimmed;
}

function validateProjectName(name) {
  if (typeof name !== 'string') {
    throw new VaultError('VALIDATION', 'Project name is required.');
  }
  const trimmed = name.trim();
  if (trimmed.length < 1 || trimmed.length > 64) {
    throw new VaultError('VALIDATION', 'Project names must be 1-64 characters.');
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new VaultError('VALIDATION', 'Project names cannot contain control characters.');
  }
  if (trimmed.toLowerCase() === 'global') {
    throw new VaultError('VALIDATION', '"Global" is reserved for the global scope.');
  }
  return trimmed;
}

function validateAgentName(name) {
  if (typeof name !== 'string') {
    throw new VaultError('VALIDATION', 'Agent name is required.');
  }
  const trimmed = name.trim();
  if (trimmed.length < 1 || trimmed.length > 64) {
    throw new VaultError('VALIDATION', 'Agent names must be 1-64 characters.');
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new VaultError('VALIDATION', 'Agent names cannot contain control characters.');
  }
  return trimmed;
}

function validateValue(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new VaultError('VALIDATION', 'Secret value is required.');
  }
  if (Buffer.byteLength(value, 'utf8') > MAX_SECRET_VALUE_BYTES) {
    throw new VaultError('VALIDATION', 'Secret value is too large (limit 256 KiB).');
  }
  return value;
}

function validateRequestedBy(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') {
    throw new VaultError('VALIDATION', 'requestedBy must be a string.');
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > MAX_REQUEST_BY_CHARS) {
    throw new VaultError('VALIDATION', `requestedBy must be 1-${MAX_REQUEST_BY_CHARS} characters.`);
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new VaultError('VALIDATION', 'requestedBy cannot contain control characters.');
  }
  return trimmed;
}

function validateRequestNote(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') {
    throw new VaultError('VALIDATION', 'Note must be a string.');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > MAX_REQUEST_NOTE_CHARS) {
    throw new VaultError('VALIDATION', `Note cannot exceed ${MAX_REQUEST_NOTE_CHARS} characters.`);
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new VaultError('VALIDATION', 'Note cannot contain control characters.');
  }
  return trimmed;
}

function isLoopbackHost(hostname) {
  const host = String(hostname).replace(/^\[|\]$/g, '').toLowerCase();
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

/** Origins are exact matches: scheme, host, and non-default port. No globs. */
function validateAllowedOrigins(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new VaultError('VALIDATION', 'Allowed origins must be a list.');
  }
  if (value.length > 20) {
    throw new VaultError('VALIDATION', 'A secret can have at most 20 allowed origins.');
  }
  const origins = [];
  for (const raw of value) {
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      throw new VaultError('VALIDATION', 'Each allowed origin must be a non-empty URL.');
    }
    let url;
    try {
      url = new URL(raw.trim());
    } catch {
      throw new VaultError('VALIDATION', `Invalid allowed origin: ${raw}`);
    }
    if (url.username || url.password || url.search || url.hash) {
      throw new VaultError('VALIDATION', 'Allowed origins cannot contain credentials, a query, or a fragment.');
    }
    if (url.pathname !== '/') {
      throw new VaultError('VALIDATION', 'Allowed origins must be only a scheme, host, and optional port.');
    }
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) {
      throw new VaultError('VALIDATION', 'Allowed origins must use https (http is only allowed for loopback).');
    }
    if (!origins.includes(url.origin)) origins.push(url.origin);
  }
  return origins;
}

function sameOrigins(left = [], right = []) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function publicSecret(secret) {
  const status = secret.status === 'pending' ? 'pending' : 'ready';
  return {
    id: secret.id,
    name: secret.name,
    projectId: secret.projectId,
    allowedOrigins: Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [],
    status,
    ...(status === 'pending' && secret.requestedBy ? { requestedBy: secret.requestedBy } : {}),
    ...(status === 'pending' && secret.requestNote ? { requestNote: secret.requestNote } : {}),
    createdAt: secret.createdAt,
    updatedAt: secret.updatedAt,
  };
}

function secretMetadata(secret) {
  const status = secret.status === 'pending' ? 'pending' : 'ready';
  return {
    id: secret.id,
    name: secret.name,
    projectId: secret.projectId,
    allowedOrigins: Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [],
    status,
    ...(status === 'pending' && secret.requestedBy ? { requestedBy: secret.requestedBy } : {}),
    ...(status === 'pending' && secret.requestNote ? { requestNote: secret.requestNote } : {}),
    createdAt: secret.createdAt,
    updatedAt: secret.updatedAt,
  };
}

function secretCiphertext(secret) {
  return {
    id: secret.id,
    v: secret.v,
    alg: secret.alg,
    nonce: secret.nonce,
    ciphertext: secret.ciphertext,
    tag: secret.tag,
  };
}

function publicAgent(agent, usage) {
  return {
    id: agent.id,
    tokenId: agent.tokenId,
    name: agent.name,
    projects: Array.isArray(agent.projects) ? [...agent.projects] : [],
    createdAt: agent.createdAt,
    revokedAt: agent.revokedAt ?? null,
    lastUsedAt: usage?.agents?.[agent.id] ?? null,
  };
}

async function readUsage(filePath) {
  const usageFile = usagePath(path.dirname(filePath));
  try {
    const parsed = JSON.parse(await fs.readFile(usageFile, 'utf8'));
    if (parsed && parsed.version === 1) {
      return {
        version: 1,
        secrets: parsed.secrets && typeof parsed.secrets === 'object' ? parsed.secrets : {},
        agents: parsed.agents && typeof parsed.agents === 'object' ? parsed.agents : {},
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
      };
    }
  } catch {
    // Missing or corrupt usage data is non-authoritative and is recreated.
  }
  return { version: 1, secrets: {}, agents: {}, updatedAt: null };
}

function normalizeV1(data, usageSeed) {
  const secrets = data.secrets.map((secret) => {
    const { lastUsedAt, ...rest } = secret;
    if (typeof lastUsedAt === 'string') usageSeed.secrets[secret.id] = lastUsedAt;
    return { ...rest, status: 'ready' };
  });
  const agents = Array.isArray(data.agents)
    ? data.agents.map((agent) => {
        const { lastUsedAt, ...rest } = agent;
        if (typeof lastUsedAt === 'string') usageSeed.agents[agent.id] = lastUsedAt;
        return rest;
      })
    : [];
  return {
    version: VAULT_VERSION,
    vaultId: data.vaultId,
    createdAt: data.createdAt,
    updatedAt: typeof data.updatedAt === 'string' ? data.updatedAt : data.createdAt,
    kdf: data.kdf,
    wrapped: data.wrapped,
    // v1 settings only held agentLockTimeoutMs, which v2 removes.
    settings: {},
    projects: data.projects,
    agents,
    secrets,
  };
}

function corrupt(field) {
  throw new VaultError('CORRUPT', `The vault file is damaged (${field}).`);
}

function normalizeV2(data, usageSeed) {
  const meta = data.meta;
  if (!meta || typeof meta !== 'object') corrupt('meta');
  if (meta.schemaVersion !== 2) corrupt('meta.schemaVersion');
  if (!Array.isArray(meta.projects) || !Array.isArray(meta.secrets)) corrupt('meta.collections');
  if (!Array.isArray(data.secrets)) corrupt('secrets');
  const ciphertexts = data.secrets;

  const metaIds = [];
  const readyIds = [];
  const pendingSet = new Set();
  for (const item of meta.secrets) {
    const id = item && typeof item === 'object' ? item.id : null;
    metaIds.push(id);
    if (item && typeof item === 'object') {
      if (item.status !== undefined && item.status !== 'ready' && item.status !== 'pending') {
        corrupt('secret.status');
      }
      if (item.status === 'pending') pendingSet.add(id);
      else readyIds.push(id);
    } else {
      readyIds.push(id);
    }
  }
  const cipherIds = ciphertexts.map((item) =>
    item && typeof item === 'object' ? item.id : null,
  );
  const metaSet = new Set(metaIds);
  const readySet = new Set(readyIds);
  const cipherSet = new Set(cipherIds);
  if (metaSet.size !== metaIds.length) corrupt('duplicate metadata id');
  if (cipherSet.size !== cipherIds.length) corrupt('duplicate ciphertext id');
  for (const id of pendingSet) {
    if (cipherSet.has(id)) corrupt('pending secret ciphertext');
  }
  if (readyIds.length !== cipherIds.length) corrupt('secret bijection');
  for (const id of readySet) {
    if (!cipherSet.has(id)) corrupt('secret bijection');
  }
  for (const id of cipherSet) {
    if (!readySet.has(id)) corrupt('secret bijection');
  }

  const cipherById = new Map(ciphertexts.map((item) => [item.id, item]));
  const secrets = meta.secrets.map((item) => {
    const { lastUsedAt, ...rest } = item;
    if (typeof lastUsedAt === 'string') usageSeed.secrets[item.id] = lastUsedAt;
    if (rest.status === 'pending') {
      if (
        rest.v !== undefined ||
        rest.alg !== undefined ||
        rest.nonce !== undefined ||
        rest.ciphertext !== undefined ||
        rest.tag !== undefined
      ) {
        corrupt('pending secret ciphertext');
      }
      return { ...rest, status: 'pending' };
    }
    if (
      (rest.requestedBy !== undefined && rest.requestedBy !== null) ||
      (rest.requestNote !== undefined && rest.requestNote !== null)
    ) {
      corrupt('secret.requestMetadata');
    }
    const ciphertext = cipherById.get(item.id);
    return {
      ...rest,
      status: 'ready',
      v: ciphertext?.v,
      alg: ciphertext?.alg,
      nonce: ciphertext?.nonce,
      ciphertext: ciphertext?.ciphertext,
      tag: ciphertext?.tag,
    };
  });

  const agents = Array.isArray(meta.agents)
    ? meta.agents.map((agent) => {
        const { lastUsedAt, ...rest } = agent;
        if (typeof lastUsedAt === 'string') usageSeed.agents[agent.id] = lastUsedAt;
        return rest;
      })
    : [];

  return {
    version: VAULT_VERSION,
    vaultId: data.vaultId,
    createdAt: data.createdAt,
    updatedAt: typeof data.updatedAt === 'string' ? data.updatedAt : data.createdAt,
    kdf: data.kdf,
    wrapped: data.wrapped,
    settings: meta.settings && typeof meta.settings === 'object' ? meta.settings : {},
    projects: meta.projects,
    agents,
    secrets,
  };
}

/** Deep structural validation, run at load so corruption never surfaces at use time. */
function validateVaultData(data) {
  if (!Array.isArray(data.projects) || !Array.isArray(data.secrets) || !Array.isArray(data.agents)) {
    corrupt('collections');
  }

  const projectIds = new Set();
  const projectNames = new Set();
  for (const project of data.projects) {
    if (!project || typeof project !== 'object') corrupt('project');
    if (!isUuid(project.id) || projectIds.has(project.id)) corrupt('project.id');
    if (typeof project.name !== 'string') corrupt('project.name');
    try {
      validateProjectName(project.name);
    } catch {
      corrupt('project.name');
    }
    if (projectNames.has(project.name)) corrupt('project.name');
    if (!isIso(project.createdAt)) corrupt('project.createdAt');
    projectIds.add(project.id);
    projectNames.add(project.name);
  }

  const secretIds = new Set();
  const nameScopes = new Set();
  for (const secret of data.secrets) {
    if (!secret || typeof secret !== 'object') corrupt('secret');
    if (!isUuid(secret.id) || secretIds.has(secret.id)) corrupt('secret.id');
    try {
      validateSecretName(secret.name);
    } catch {
      corrupt('secret.name');
    }
    if (secret.projectId !== null && !projectIds.has(secret.projectId)) {
      corrupt('secret.projectId');
    }
    const key = `${secret.projectId ?? 'global'}:${secret.name}`;
    if (nameScopes.has(key)) corrupt('secret.duplicate');
    nameScopes.add(key);
    if (!isIso(secret.createdAt) || !isIso(secret.updatedAt)) corrupt('secret.timestamp');
    const origins = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [];
    if (secret.status !== 'ready' && secret.status !== 'pending') corrupt('secret.status');
    try {
      validateAllowedOrigins(origins);
    } catch {
      corrupt('secret.allowedOrigins');
    }
    if (secret.status === 'pending') {
      if (
        secret.v !== undefined ||
        secret.alg !== undefined ||
        secret.nonce !== undefined ||
        secret.ciphertext !== undefined ||
        secret.tag !== undefined
      ) {
        corrupt('secret.ciphertext');
      }
      if (secret.requestedBy !== undefined && secret.requestedBy !== null) {
        try {
          validateRequestedBy(secret.requestedBy);
        } catch {
          corrupt('secret.requestedBy');
        }
      }
      if (secret.requestNote !== undefined && secret.requestNote !== null) {
        try {
          validateRequestNote(secret.requestNote);
        } catch {
          corrupt('secret.requestNote');
        }
      }
    } else {
      if (
        (secret.requestedBy !== undefined && secret.requestedBy !== null) ||
        (secret.requestNote !== undefined && secret.requestNote !== null)
      ) {
        corrupt('secret.requestMetadata');
      }
      if (secret.v !== 1 || secret.alg !== 'aes-256-gcm') corrupt('secret.ciphertext');
      const nonce = Buffer.from(String(secret.nonce ?? ''), 'base64');
      const tag = Buffer.from(String(secret.tag ?? ''), 'base64');
      const ciphertext = Buffer.from(String(secret.ciphertext ?? ''), 'base64');
      if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
        corrupt('secret.ciphertext');
      }
    }
    secretIds.add(secret.id);
  }

  const agentIds = new Set();
  const tokenIds = new Set();
  for (const agent of data.agents) {
    if (!agent || typeof agent !== 'object') corrupt('agent');
    if (!isUuid(agent.id) || agentIds.has(agent.id)) corrupt('agent.id');
    if (
      typeof agent.tokenId !== 'string' ||
      !TOKEN_ID_PATTERN.test(agent.tokenId) ||
      tokenIds.has(agent.tokenId)
    ) {
      corrupt('agent.tokenId');
    }
    const tokenHash = Buffer.from(String(agent.tokenHash ?? ''), 'base64');
    if (tokenHash.length !== 32) corrupt('agent.tokenHash');
    if (typeof agent.name !== 'string' || agent.name.trim().length === 0) corrupt('agent.name');
    if (!Array.isArray(agent.projects)) corrupt('agent.projects');
    for (const id of agent.projects) {
      if (!projectIds.has(id)) corrupt('agent.projects');
    }
    if (!isIso(agent.createdAt)) corrupt('agent.createdAt');
    if (agent.revokedAt !== null && agent.revokedAt !== undefined && !isIso(agent.revokedAt)) {
      corrupt('agent.revokedAt');
    }
    agentIds.add(agent.id);
    tokenIds.add(agent.tokenId);
  }
}

export class Vault {
  constructor(filePath, data) {
    this.filePath = filePath;
    this.data = data;
    this.masterKey = null;
    this.lockGeneration = 0;
    this._masterKeyGeneration = 0;
    this._rotating = false;
    this._writeChain = Promise.resolve();
    this._usageChain = Promise.resolve();
    this.usage = { version: 1, secrets: {}, agents: {}, updatedAt: null };
    this._lastUsageFlush = 0;
    this.needsMigration = false;
    this._loadedMeta = null;
    this._loadedMetaMac = null;
    this._migrationInfo = null;
    this.onIntegrityFailure = null;
  }

  static async load(filePath) {
    let raw;
    try {
      raw = await fs.readFile(filePath, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw new VaultError('CORRUPT', 'The vault file could not be read.');
    }

    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      throw new VaultError('CORRUPT', 'The vault file is not valid JSON.');
    }

    if (
      !data ||
      !SUPPORTED_VERSIONS.has(data.version) ||
      typeof data.vaultId !== 'string' ||
      typeof data.createdAt !== 'string' ||
      !data.kdf ||
      typeof data.kdf !== 'object' ||
      !data.wrapped ||
      typeof data.wrapped !== 'object'
    ) {
      throw new VaultError('CORRUPT', 'The vault file has an unsupported format.');
    }

    for (const method of ['passphrase', 'keycode']) {
      if (data.kdf[method]) {
        try {
          if (method === 'passphrase') assertSupportedKdf(data.kdf[method]);
          else if (data.kdf[method].type !== 'hkdf-sha256') throw new Error('bad type');
        } catch {
          throw new VaultError('CORRUPT', 'The vault file has invalid KDF parameters.');
        }
        if (!data.wrapped[method]) {
          throw new VaultError('CORRUPT', 'The vault file is missing wrapped key material.');
        }
      }
    }

    if (!data.kdf.passphrase && !data.kdf.keycode) {
      throw new VaultError('CORRUPT', 'The vault has no configured unlock method.');
    }

    const usageSeed = { secrets: {}, agents: {} };
    let normalized;
    try {
      if (data.version === 1) {
        if (!Array.isArray(data.projects) || !Array.isArray(data.secrets)) {
          throw new VaultError('CORRUPT', 'The vault file has an unsupported format.');
        }
        normalized = normalizeV1(data, usageSeed);
      } else {
        normalized = normalizeV2(data, usageSeed);
      }
    } catch (error) {
      if (error instanceof VaultError) throw error;
      throw new VaultError('CORRUPT', 'The vault file is damaged (structure).');
    }

    validateVaultData(normalized);

    const vault = new Vault(filePath, normalized);
    vault.needsMigration = data.version === 1;
    vault._loadedMeta = data.version === 2 ? data.meta : null;
    vault._loadedMetaMac = data.version === 2 ? data.metaMac : null;
    vault.usage = await readUsage(filePath);
    for (const [id, at] of Object.entries(usageSeed.secrets)) {
      if (!vault.usage.secrets[id]) vault.usage.secrets[id] = at;
    }
    for (const [id, at] of Object.entries(usageSeed.agents)) {
      if (!vault.usage.agents[id]) vault.usage.agents[id] = at;
    }
    return vault;
  }

  /**
   * Creates a new vault. `passphrase` configures passphrase unlock;
   * `keyCode: true` additionally (or instead) configures a generated key code.
   */
  static async create(filePath, { passphrase = null, keyCode = false } = {}) {
    if (passphrase !== null) validatePassphrase(passphrase);
    if (!passphrase && !keyCode) {
      throw new VaultError('VALIDATION', 'Choose a passphrase or a key code.');
    }

    await fs.mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });

    const createdAt = nowIso();
    const data = {
      version: VAULT_VERSION,
      vaultId: crypto.randomUUID(),
      createdAt,
      updatedAt: createdAt,
      kdf: {},
      wrapped: {},
      settings: {},
      projects: [],
      agents: [],
      secrets: [],
    };

    const masterKey = createMasterKey();
    let generatedKeyCode = null;

    try {
      if (passphrase) {
        const salt = generateSalt(16);
        data.kdf.passphrase = passphraseKdfRecord(salt);
        const kek = await derivePassphraseKey(passphrase, salt);
        try {
          data.wrapped.passphrase = wrapMasterKey(kek, masterKey, wrapAad(data.vaultId, 'passphrase'));
        } finally {
          wipe(kek);
        }
      }

      if (keyCode) {
        const salt = generateSalt(16);
        data.kdf.keycode = keycodeKdfRecord(salt);
        generatedKeyCode = generateKeyCode();
        const kek = deriveKeyCodeKey(generatedKeyCode, salt);
        try {
          data.wrapped.keycode = wrapMasterKey(kek, masterKey, wrapAad(data.vaultId, 'keycode'));
        } finally {
          wipe(kek);
        }
      }

      const vault = new Vault(filePath, data);
      // The user just supplied the credential; the vault starts unlocked.
      vault.masterKey = masterKey;
      vault._masterKeyGeneration += 1;
      await vault._writeInitial();
      return { vault, keyCode: generatedKeyCode };
    } catch (error) {
      wipe(masterKey);
      if (error.code === 'EEXIST') {
        throw new VaultError('VAULT_EXISTS', 'A vault already exists.');
      }
      throw error;
    }
  }

  _buildMeta() {
    return {
      schemaVersion: 2,
      settings: this.data.settings,
      projects: this.data.projects,
      secrets: this.data.secrets.map(secretMetadata),
      agents: this.data.agents,
    };
  }

  _buildRecord() {
    this._assertUnlocked();
    const meta = this._buildMeta();
    const metaKey = deriveMetaKey(this.masterKey, this.data.vaultId);
    let metaMac;
    try {
      metaMac = computeMetaMac(metaKey, meta);
    } finally {
      wipe(metaKey);
    }
    return {
      version: VAULT_VERSION,
      vaultId: this.data.vaultId,
      createdAt: this.data.createdAt,
      updatedAt: this.data.updatedAt,
      kdf: this.data.kdf,
      wrapped: this.data.wrapped,
      meta,
      metaMac: { alg: 'hmac-sha256', v: 1, mac: metaMac },
      secrets: this.data.secrets
        .filter((secret) => secret.status !== 'pending')
        .map(secretCiphertext),
    };
  }

  async _writeInitial() {
    const record = this._buildRecord();
    const handle = await fs.open(this.filePath, 'wx', 0o600);
    try {
      await handle.writeFile(JSON.stringify(record, null, 2), 'utf8');
      await handle.sync();
    } catch (error) {
      await handle.close().catch(() => {});
      await fs.unlink(this.filePath).catch(() => {});
      throw error;
    }
    await handle.close();
    await fs.chmod(this.filePath, 0o600).catch(() => {});
    await fsyncDir(path.dirname(this.filePath));
  }

  get isUnlocked() {
    return Buffer.isBuffer(this.masterKey) && this.masterKey.length === 32;
  }

  get vaultId() {
    return this.data.vaultId;
  }

  configuredMethods() {
    return Object.keys(this.data.kdf);
  }

  get settings() {
    return this.data.settings && typeof this.data.settings === 'object' ? this.data.settings : {};
  }

  /**
   * Re-checks a credential against the live master key without disturbing it.
   * Used to re-authenticate the browser while agents keep working.
   */
  async verifyCredential({ method, credential }) {
    this._assertUnlocked();
    if (method !== 'passphrase' && method !== 'keycode') {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
    const kdf = this.data.kdf[method];
    const wrapped = this.data.wrapped[method];
    if (!kdf || !wrapped || typeof credential !== 'string' || credential.length === 0) {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
    if (method === 'keycode') validateKeyCodeOrThrow(credential);

    const startLockGen = this.lockGeneration;
    const startKeyGen = this._masterKeyGeneration;
    let kek;
    let candidate;
    try {
      const salt = Buffer.from(kdf.salt, 'base64');
      if (salt.length < 16) throw new Error('bad salt');
      kek =
        method === 'passphrase'
          ? await derivePassphraseKey(credential, salt, kdf)
          : deriveKeyCodeKey(credential, salt);
      if (this.lockGeneration !== startLockGen || !this.isUnlocked) {
        throw new VaultError('LOCKED', 'The vault was locked while verifying credentials.');
      }
      if (this._masterKeyGeneration !== startKeyGen) {
        throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
      }
      candidate = unwrapMasterKey(kek, wrapped, wrapAad(this.data.vaultId, method));
      if (!constantTimeEqual(candidate.toString('hex'), this.masterKey.toString('hex'))) {
        throw new Error('mismatch');
      }
      return true;
    } catch (error) {
      if (error instanceof VaultError) throw error;
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    } finally {
      wipe(kek);
      if (candidate) wipe(candidate);
    }
  }

  /**
   * Derives a key-encryption key for an existing slot. Malformed key codes are
   * input errors; any other derivation failure is treated as a bad credential.
   */
  async _deriveKek(method, credential, kdf = this.data.kdf[method]) {
    if (typeof credential !== 'string' || credential.length === 0) {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
    if (method === 'keycode') validateKeyCodeOrThrow(credential);
    if (!kdf || typeof kdf !== 'object') {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
    const salt = Buffer.from(String(kdf.salt ?? ''), 'base64');
    if (salt.length < 16) {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
    try {
      return method === 'passphrase'
        ? await derivePassphraseKey(credential, salt, kdf)
        : deriveKeyCodeKey(credential, salt);
    } catch (error) {
      if (error instanceof VaultError) throw error;
      if (error?.code === 'VALIDATION') {
        throw new VaultError('VALIDATION', error.message);
      }
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    }
  }

  /** Unwraps a master key with a credential from an existing slot. */
  async _masterKeyFor(method, credential) {
    const kek = await this._deriveKek(method, credential);
    try {
      return unwrapMasterKey(kek, this.data.wrapped[method], wrapAad(this.data.vaultId, method));
    } catch {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
    } finally {
      wipe(kek);
    }
  }

  /**
   * Rotates a credential (and optionally the master key). The new state is
   * fully prepared in memory first, then committed with a single atomic write,
   * so a failure at any point leaves the file untouched.
   */
  async rotateCredential({ current, next, rotateMasterKey = false, secondary = null } = {}) {
    this._assertUnlocked();
    if (this._rotating) {
      throw new VaultError(
        'ROTATION_IN_PROGRESS',
        'A credential rotation is already in progress. Wait and try again.',
      );
    }
    const currentMethod = current?.method;
    const nextMethod = next?.method;
    if (currentMethod !== 'passphrase' && currentMethod !== 'keycode') {
      throw new VaultError('VALIDATION', 'Choose the credential method you are rotating from.');
    }
    if (nextMethod !== 'passphrase' && nextMethod !== 'keycode') {
      throw new VaultError('VALIDATION', 'Choose the credential method you are rotating to.');
    }
    if (typeof rotateMasterKey !== 'boolean') {
      throw new VaultError('VALIDATION', 'rotateMasterKey must be true or false.');
    }
    const newPassphrase =
      nextMethod === 'passphrase' ? validatePassphrase(next.passphrase) : null;

    this._rotating = true;
    const startKeyGen = this._masterKeyGeneration;
    const assertSameMasterKey = () => {
      this._assertUnlocked();
      if (this._masterKeyGeneration !== startKeyGen) {
        throw new VaultError(
          'CONFLICT',
          'The vault master key changed while rotating credentials. Retry the operation.',
        );
      }
    };

    let oldMasterKey = null;
    let newMasterKey = null;
    let secondaryKek = null;
    let secondaryCandidate = null;

    try {
      assertSameMasterKey();
      oldMasterKey = await this._masterKeyFor(currentMethod, current?.credential);
      // The scrypt/HKDF await above is a lock/generation boundary: a lock or
      // concurrent rotation may have changed or wiped the key while it ran.
      assertSameMasterKey();
      if (!constantTimeEqual(oldMasterKey.toString('hex'), this.masterKey.toString('hex'))) {
        throw new VaultError('BAD_CREDENTIAL', 'Unable to verify that credential.');
      }

      // A secondary slot only survives when the rotated credential keeps the
      // same method; changing methods replaces the current slot.
      const otherMethod = nextMethod === 'passphrase' ? 'keycode' : 'passphrase';
      const secondaryMethod =
        currentMethod === nextMethod &&
        this.data.kdf[otherMethod] &&
        this.data.wrapped[otherMethod]
          ? otherMethod
          : null;

      if (secondaryMethod && rotateMasterKey && (!secondary || typeof secondary !== 'object')) {
        throw new VaultError(
          'SECONDARY_SLOT_REQUIRED',
          `This vault also has a ${secondaryMethod} credential. Choose how to handle it while rotating the master key.`,
          { method: secondaryMethod },
        );
      }
      if (
        secondaryMethod &&
        rotateMasterKey &&
        typeof secondary.action !== 'string'
      ) {
        throw new VaultError('VALIDATION', 'Choose a secondary credential action.');
      }
      if (!secondaryMethod && rotateMasterKey && secondary) {
        throw new VaultError('VALIDATION', 'This vault has no secondary credential slot.');
      }

      const targetMasterKey = rotateMasterKey ? createMasterKey() : this.masterKey;
      if (rotateMasterKey) newMasterKey = targetMasterKey;

      const nextKdf = { ...this.data.kdf };
      const nextWrapped = { ...this.data.wrapped };
      if (currentMethod !== nextMethod) {
        delete nextKdf[currentMethod];
        delete nextWrapped[currentMethod];
      }

      let returnedKeyCode = null;

      if (nextMethod === 'passphrase') {
        const salt = generateSalt(16);
        nextKdf.passphrase = passphraseKdfRecord(salt);
        assertSameMasterKey();
        const kek = await derivePassphraseKey(newPassphrase, salt);
        try {
          assertSameMasterKey();
          nextWrapped.passphrase = wrapMasterKey(
            kek,
            targetMasterKey,
            wrapAad(this.data.vaultId, 'passphrase'),
          );
        } finally {
          wipe(kek);
        }
      } else {
        returnedKeyCode = generateKeyCode();
        const salt = generateSalt(16);
        nextKdf.keycode = keycodeKdfRecord(salt);
        const kek = deriveKeyCodeKey(returnedKeyCode, salt);
        try {
          nextWrapped.keycode = wrapMasterKey(
            kek,
            targetMasterKey,
            wrapAad(this.data.vaultId, 'keycode'),
          );
        } finally {
          wipe(kek);
        }
      }

      let secondaryDropped = false;
      if (secondaryMethod && rotateMasterKey) {
        if (secondary.action === 'drop') {
          // This is the only path that removes a slot, and it is explicit.
          delete nextKdf[secondaryMethod];
          delete nextWrapped[secondaryMethod];
          secondaryDropped = true;
        } else if (secondary.action === 'rewrap') {
          if (secondary.method !== undefined && secondary.method !== secondaryMethod) {
            throw new VaultError(
              'VALIDATION',
              `The secondary credential must be a ${secondaryMethod}.`,
            );
          }
          assertSameMasterKey();
          secondaryKek = await this._deriveKek(
            secondaryMethod,
            secondary.credential,
            this.data.kdf[secondaryMethod],
          );
          assertSameMasterKey();
          try {
            secondaryCandidate = unwrapMasterKey(
              secondaryKek,
              this.data.wrapped[secondaryMethod],
              wrapAad(this.data.vaultId, secondaryMethod),
            );
            if (
              !constantTimeEqual(
                secondaryCandidate.toString('hex'),
                oldMasterKey.toString('hex'),
              )
            ) {
              throw new Error('mismatch');
            }
          } catch (error) {
            if (error instanceof VaultError) throw error;
            if (error?.code === 'VALIDATION') {
              throw new VaultError('VALIDATION', error.message);
            }
            throw new VaultError('BAD_CREDENTIAL', 'Unable to verify the secondary credential.');
          } finally {
            if (secondaryCandidate) {
              wipe(secondaryCandidate);
              secondaryCandidate = null;
            }
          }
          nextWrapped[secondaryMethod] = wrapMasterKey(
            secondaryKek,
            targetMasterKey,
            wrapAad(this.data.vaultId, secondaryMethod),
          );
        } else if (secondary.action === 'regenerateRecovery') {
          if (secondaryMethod !== 'keycode') {
            throw new VaultError('VALIDATION', 'Only a recovery key code can be regenerated.');
          }
          returnedKeyCode = generateKeyCode();
          const salt = generateSalt(16);
          nextKdf.keycode = keycodeKdfRecord(salt);
          const kek = deriveKeyCodeKey(returnedKeyCode, salt);
          try {
            nextWrapped.keycode = wrapMasterKey(
              kek,
              targetMasterKey,
              wrapAad(this.data.vaultId, 'keycode'),
            );
          } finally {
            wipe(kek);
          }
        } else {
          throw new VaultError(
            'VALIDATION',
            'secondary.action must be "rewrap", "regenerateRecovery", or "drop".',
          );
        }
      }

      if (!nextKdf.passphrase && !nextKdf.keycode) {
        throw new VaultError('VALIDATION', 'At least one credential must remain.');
      }

      // Re-encrypt every secret under the new key before touching the vault
      // state. The AAD is unchanged, so only the key and nonce differ.
      const nextSecrets = rotateMasterKey
        ? this.data.secrets.map((secret) => {
            if (secret.status === 'pending') return { ...secret };
            const value = decrypt(oldMasterKey, secret, this._secretAad(secret));
            return { ...secret, ...encrypt(targetMasterKey, value, this._secretAad(secret)) };
          })
        : this.data.secrets;

      // Re-check immediately before committing: no await may run between this
      // assertion and the in-memory swap / _persist() call.
      assertSameMasterKey();

      const previousData = this.data;
      let previousMasterKey = this.masterKey;
      const previousKeyGen = this._masterKeyGeneration;
      const previousMeta = this._loadedMeta;
      const previousMetaMac = this._loadedMetaMac;

      this.data = {
        ...this.data,
        kdf: nextKdf,
        wrapped: nextWrapped,
        secrets: nextSecrets,
      };
      if (rotateMasterKey) {
        this.masterKey = newMasterKey;
        this._masterKeyGeneration += 1;
      }

      try {
        await this._persist();
      } catch (error) {
        this.data = previousData;
        this.masterKey = previousMasterKey;
        this._masterKeyGeneration = previousKeyGen;
        this._loadedMeta = previousMeta;
        this._loadedMetaMac = previousMetaMac;
        throw error;
      }

      // The metadata MAC now belongs to a possibly different key; do not try
      // to re-verify it against the values loaded before the rotation.
      this._loadedMeta = null;
      this._loadedMetaMac = null;

      if (rotateMasterKey) {
        wipe(previousMasterKey);
        previousMasterKey = null;
      }

      return {
        ok: true,
        methods: this.configuredMethods(),
        ...(returnedKeyCode ? { keyCode: returnedKeyCode } : {}),
        ...(secondaryDropped ? { secondaryDropped: true } : {}),
      };
    } finally {
      this._rotating = false;
      wipe(oldMasterKey);
      wipe(secondaryKek);
      if (secondaryCandidate) wipe(secondaryCandidate);
      if (newMasterKey && this.masterKey !== newMasterKey) wipe(newMasterKey);
    }
  }

  _assertUnlocked() {
    if (!this.isUnlocked) {
      throw new VaultError('LOCKED', 'The vault is locked.');
    }
  }

  _verifyMetaOrThrow() {
    // Vaults created or migrated in this process are trusted in memory.
    if (!this._loadedMeta || !this._loadedMetaMac) return;
    const metaKey = deriveMetaKey(this.masterKey, this.data.vaultId);
    let ok = false;
    try {
      ok = verifyMetaMac(metaKey, this._loadedMeta, this._loadedMetaMac);
    } finally {
      wipe(metaKey);
    }
    if (!ok) {
      this.lock();
      throw new VaultError('CORRUPT', 'Vault metadata failed authentication.');
    }
    this._loadedMeta = null;
    this._loadedMetaMac = null;
  }

  async _migrateIfNeeded() {
    if (!this.needsMigration) return;
    const iso = new Date().toISOString();
    const backupPath = `${this.filePath}.v1-backup-${iso}`;
    try {
      const original = await fs.readFile(this.filePath);
      await atomicWrite(backupPath, original);
      await fs.chmod(backupPath, 0o600).catch(() => {});

      await this._persist();
      this.needsMigration = false;
      this._loadedMeta = null;
      this._loadedMetaMac = null;
      this._migrationInfo = { backupPath };
      await this._flushUsage().catch(() => {});
    } catch (error) {
      this.lock();
      if (error instanceof VaultError) throw error;
      throw new VaultError('MIGRATION_FAILED', 'The vault could not be migrated to v2.');
    }
  }

  takeMigrationInfo() {
    const info = this._migrationInfo;
    this._migrationInfo = null;
    return info;
  }

  bumpLockGeneration() {
    this.lockGeneration += 1;
  }

  async unlock({ method, credential }) {
    if (method !== 'passphrase' && method !== 'keycode') {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to unlock the vault.');
    }
    const kdf = this.data.kdf[method];
    const wrapped = this.data.wrapped[method];
    if (!kdf || !wrapped || typeof credential !== 'string' || credential.length === 0) {
      throw new VaultError('BAD_CREDENTIAL', 'Unable to unlock the vault.');
    }
    if (method === 'keycode') validateKeyCodeOrThrow(credential);

    const startLockGen = this.lockGeneration;
    let kek;
    let unwrappedKey = null;
    try {
      const salt = Buffer.from(kdf.salt, 'base64');
      if (salt.length < 16) throw new Error('bad salt');
      kek =
        method === 'passphrase'
          ? await derivePassphraseKey(credential, salt, kdf)
          : deriveKeyCodeKey(credential, salt);
      if (this.lockGeneration !== startLockGen) {
        throw new VaultError('LOCKED', 'The vault was locked while unlocking.');
      }
      unwrappedKey = unwrapMasterKey(kek, wrapped, wrapAad(this.data.vaultId, method));
      if (this.masterKey) {
        wipe(this.masterKey);
        this.masterKey = null;
      }
      this.masterKey = unwrappedKey;
      this._masterKeyGeneration += 1;
      this._verifyMetaOrThrow();
      await this._migrateIfNeeded();
      if (this.lockGeneration !== startLockGen || !this.isUnlocked) {
        if (this.masterKey) {
          wipe(this.masterKey);
          this.masterKey = null;
          this._masterKeyGeneration += 1;
        }
        throw new VaultError('LOCKED', 'The vault was locked while unlocking.');
      }
      return true;
    } catch (error) {
      if (error instanceof VaultError) {
        if (error.code !== 'LOCKED') this.lock();
        throw error;
      }
      this.lock();
      throw new VaultError('BAD_CREDENTIAL', 'Unable to unlock the vault.');
    } finally {
      wipe(kek);
      if (unwrappedKey && this.masterKey !== unwrappedKey) wipe(unwrappedKey);
    }
  }

  lock() {
    this.lockGeneration += 1;
    if (this.masterKey) {
      wipe(this.masterKey);
      this.masterKey = null;
      this._masterKeyGeneration += 1;
    }
    if (this.usage) this._flushUsage().catch(() => {});
  }

  _wrapAad(method) {
    return wrapAad(this.data.vaultId, method);
  }

  _secretAad(secret) {
    return `secrets-manager:v1:${this.data.vaultId}:secret:${secret.id}:${
      secret.projectId ?? 'global'
    }:${secret.name}`;
  }

  _encryptSecret(secret, value) {
    return encrypt(this.masterKey, value, this._secretAad(secret));
  }

  _assertSecretReady(secret) {
    if (secret.status === 'pending') {
      throw new VaultError(
        'SECRET_PENDING',
        `Secret "${secret.name}" is pending a value. Add its value in the BaseVault web UI first.`,
      );
    }
  }

  _decryptSecret(secret) {
    this._assertSecretReady(secret);
    try {
      return decrypt(this.masterKey, secret, this._secretAad(secret));
    } catch {
      // A GCM authentication failure is a fail-closed integrity event: drop
      // the key before surfacing the error so no further operation can use it.
      const details = {
        secretId: secret?.id ?? null,
        name: secret?.name ?? null,
        projectId: secret?.projectId ?? null,
      };
      this.lock();
      if (typeof this.onIntegrityFailure === 'function') {
        try {
          this.onIntegrityFailure(details);
        } catch {
          // Auditing must never mask the integrity failure.
        }
      }
      throw new VaultError('CORRUPT', 'A secret could not be decrypted; the vault may be damaged.');
    }
  }

  async _persist() {
    this._assertUnlocked();
    this.data.updatedAt = nowIso();
    const snapshot = JSON.stringify(this._buildRecord(), null, 2);
    const run = this._writeChain.catch(() => {}).then(async () => {
      await atomicWrite(this.filePath, snapshot);
    });
    this._writeChain = run.catch(() => {});
    return run;
  }

  async _flushUsage() {
    const usageFile = usagePath(path.dirname(this.filePath));
    this.usage.updatedAt = nowIso();
    const snapshot = JSON.stringify(this.usage, null, 2);
    // Serialize usage writes so a lock/exit flush cannot race a throttled one.
    const run = this._usageChain
      .catch(() => {})
      .then(() => atomicWrite(usageFile, snapshot));
    this._usageChain = run.catch(() => {});
    await run;
    this._lastUsageFlush = Date.now();
  }

  /** Awaits all queued usage writes; used on lock, exit, and in tests. */
  async flushUsage() {
    this._flushUsage().catch(() => {});
    await this._usageChain;
  }

  _maybeFlushUsage() {
    if (Date.now() - this._lastUsageFlush < USAGE_FLUSH_MS) return;
    this._flushUsage().catch(() => {});
  }

  markSecretUsed(id) {
    if (!id) return;
    this.usage.secrets[id] = nowIso();
    this._maybeFlushUsage();
  }

  markAgentUsed(id) {
    if (!id) return;
    this.usage.agents[id] = nowIso();
    this._maybeFlushUsage();
  }

  _findProject(projectId) {
    return this.data.projects.find((project) => project.id === projectId) || null;
  }

  _requireProjectByName(name) {
    if (typeof name !== 'string') {
      throw new VaultError('VALIDATION', 'Project name is required.');
    }
    const project = this.data.projects.find((item) => item.name === name.trim());
    if (!project) {
      throw new VaultError('NOT_FOUND', `Project "${name.trim()}" was not found.`);
    }
    return project;
  }

  _validateProjectId(projectId) {
    if (projectId === null || projectId === undefined) return null;
    if (typeof projectId !== 'string' || !this._findProject(projectId)) {
      throw new VaultError('NOT_FOUND', 'Project was not found.');
    }
    return projectId;
  }

  _scopeHasName(name, projectId, exceptId = null) {
    return this.data.secrets.some(
      (secret) =>
        secret.name === name &&
        secret.projectId === projectId &&
        secret.id !== exceptId,
    );
  }

  _findSecretById(id) {
    const secret = this.data.secrets.find((item) => item.id === id);
    if (!secret) throw new VaultError('NOT_FOUND', 'Secret was not found.');
    return secret;
  }

  static _isGlobalScope(projectName) {
    return projectName === null || projectName === undefined || projectName === 'global';
  }

  listProjects() {
    this._assertUnlocked();
    return this.data.projects.map((project) => ({
      id: project.id,
      name: project.name,
      createdAt: project.createdAt,
      secretCount: this.data.secrets.filter((secret) => secret.projectId === project.id).length,
    }));
  }

  listSecrets() {
    this._assertUnlocked();
    return this.data.secrets.map((secret) => ({
      ...publicSecret(secret),
      lastUsedAt: this.usage.secrets[secret.id] ?? null,
    }));
  }

  listAgents() {
    this._assertUnlocked();
    return this.data.agents.map((agent) => publicAgent(agent, this.usage));
  }

  async createProject(name) {
    this._assertUnlocked();
    const validName = validateProjectName(name);
    if (this.data.projects.some((project) => project.name === validName)) {
      throw new VaultError('CONFLICT', `Project "${validName}" already exists.`);
    }
    const project = { id: crypto.randomUUID(), name: validName, createdAt: nowIso() };
    const previousUpdatedAt = this.data.updatedAt;
    this.data.projects.push(project);
    try {
      await this._persist();
    } catch (error) {
      this.data.projects = this.data.projects.filter((item) => item.id !== project.id);
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return { id: project.id, name: project.name, createdAt: project.createdAt, secretCount: 0 };
  }

  async renameProject(projectId, name) {
    this._assertUnlocked();
    const project = this._findProject(projectId);
    if (!project) throw new VaultError('NOT_FOUND', 'Project was not found.');
    const validName = validateProjectName(name);
    if (this.data.projects.some((item) => item.name === validName && item.id !== projectId)) {
      throw new VaultError('CONFLICT', `Project "${validName}" already exists.`);
    }
    const previousName = project.name;
    const previousUpdatedAt = this.data.updatedAt;
    project.name = validName;
    try {
      await this._persist();
    } catch (error) {
      project.name = previousName;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return { id: project.id, name: project.name, createdAt: project.createdAt };
  }

  /**
   * Builds a global-scope name that is not already taken. Preference order is
   * the original name, then `NAME_<Project>`, then a numeric suffix. The
   * project-derived suffix is sanitized to match SECRET_NAME_PATTERN so a
   * collision-renamed secret always survives deep load validation.
   */
  _uniqueGlobalName(baseName, projectName, taken) {
    const base = String(baseName).slice(0, 128);
    const sanitize = (value) => {
      const cleaned = String(value ?? '')
        .replace(/[^A-Za-z0-9._-]+/g, '_')
        .replace(/^[^A-Za-z0-9]+/, '');
      return cleaned.slice(0, 64) || 'Project';
    };
    const suffix = sanitize(projectName);

    const build = (tail) => {
      const room = Math.max(1, 128 - tail.length);
      const head = base.slice(0, room - 1);
      return `${head}${tail}`.slice(0, 128);
    };

    let candidate = base;
    if (!taken.has(candidate)) return candidate;

    candidate = build(`_${suffix}`);
    if (!taken.has(candidate)) return candidate;

    for (let index = 2; ; index += 1) {
      candidate = build(`_${suffix}_${index}`);
      if (!taken.has(candidate)) return candidate;
    }
  }

  /**
   * Deleting a project never destroys secrets; they become global. A global
   * secret with the same name would be ambiguous, so by default the delete is
   * refused with the collision list. `onCollision: "rename"` moves the
   * colliding secrets to unique global names instead, re-encrypting them
   * because the AAD binds the name.
   */
  async deleteProject(projectId, { onCollision = 'refuse' } = {}) {
    this._assertUnlocked();
    if (onCollision !== 'refuse' && onCollision !== 'rename') {
      throw new VaultError('VALIDATION', 'onCollision must be "refuse" or "rename".');
    }
    const project = this._findProject(projectId);
    if (!project) throw new VaultError('NOT_FOUND', 'Project was not found.');

    const affected = this.data.secrets.filter((secret) => secret.projectId === projectId);
    const affectedReady = affected.filter((secret) => secret.status !== 'pending');
    const affectedPending = affected.filter((secret) => secret.status === 'pending');
    const globalNames = new Set(
      this.data.secrets
        .filter((secret) => secret.projectId === null)
        .map((secret) => secret.name),
    );
    const collisions = affectedReady
      .filter((secret) => globalNames.has(secret.name))
      .map((secret) => secret.name);

    if (collisions.length > 0 && onCollision === 'refuse') {
      throw new VaultError(
        'PROJECT_DELETE_COLLISION',
        `Deleting "${project.name}" would collide with ${
          collisions.length === 1 ? 'an existing Global secret' : 'existing Global secrets'
        }: ${collisions.join(', ')}. Rename those secrets first, or choose to rename automatically.`,
        { collisions },
      );
    }

    // Decrypt and build replacements first so a damaged secret cannot leave
    // the in-memory vault half-moved. Pending entries inside a deleted project
    // are removed cleanly so unpopulated placeholders never leak into Global.
    const taken = new Set(globalNames);
    const replacements = affectedReady.map((secret) => {
      const value = this._decryptSecret(secret);
      const name = taken.has(secret.name)
        ? this._uniqueGlobalName(secret.name, project.name, taken)
        : secret.name;
      taken.add(name);
      // AAD binds scope and name, so the ciphertext must be recreated.
      const replacement = { ...secret, projectId: null, name };
      Object.assign(replacement, this._encryptSecret(replacement, value));
      replacement.updatedAt = nowIso();
      return { secret, replacement, renamed: name !== secret.name };
    });
    const renamed = replacements.filter((item) => item.renamed).length;

    const secretBackups = replacements.map(({ secret }) => ({ secret, backup: { ...secret } }));
    const pendingIds = new Set(affectedPending.map((secret) => secret.id));
    const previousSecrets = this.data.secrets;
    const previousProjects = this.data.projects;
    const previousAgents = this.data.agents;
    const previousUpdatedAt = this.data.updatedAt;

    for (const { secret, replacement } of replacements) Object.assign(secret, replacement);
    if (pendingIds.size > 0) {
      this.data.secrets = this.data.secrets.filter((item) => !pendingIds.has(item.id));
    }
    this.data.projects = this.data.projects.filter((item) => item.id !== projectId);
    // Deleting a project removes its id from every agent record in the same write.
    this.data.agents = this.data.agents.map((agent) => ({
      ...agent,
      projects: Array.isArray(agent.projects)
        ? agent.projects.filter((id) => id !== projectId)
        : [],
    }));
    try {
      await this._persist();
    } catch (error) {
      for (const { secret, backup } of secretBackups) Object.assign(secret, backup);
      this.data.secrets = previousSecrets;
      this.data.projects = previousProjects;
      this.data.agents = previousAgents;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    for (const id of pendingIds) delete this.usage.secrets[id];
    return {
      movedSecrets: affectedReady.length,
      renamed,
      ...(affectedPending.length > 0 ? { deletedPending: affectedPending.length } : {}),
    };
  }

  async createSecret({ name, value, projectId = null, allowedOrigins = [] }) {
    this._assertUnlocked();
    const validName = validateSecretName(name);
    const validValue = validateValue(value);
    const validProjectId = this._validateProjectId(projectId);
    const validAllowedOrigins = validateAllowedOrigins(allowedOrigins);
    if (this._scopeHasName(validName, validProjectId)) {
      throw new VaultError('CONFLICT', `Secret "${validName}" already exists in this scope.`);
    }

    const secret = {
      id: crypto.randomUUID(),
      name: validName,
      projectId: validProjectId,
      allowedOrigins: validAllowedOrigins,
      status: 'ready',
      createdAt: nowIso(),
      updatedAt: nowIso(),
    };
    Object.assign(secret, this._encryptSecret(secret, validValue));
    const previousUpdatedAt = this.data.updatedAt;
    this.data.secrets.push(secret);
    try {
      await this._persist();
    } catch (error) {
      this.data.secrets = this.data.secrets.filter((item) => item.id !== secret.id);
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return publicSecret(secret);
  }

  async scaffoldSecret({
    name,
    projectName,
    allowedOrigins = [],
    requestedBy = null,
    requestNote = null,
  }) {
    this._assertUnlocked();
    if (Vault._isGlobalScope(projectName)) {
      throw new VaultError(
        'PROJECT_NOT_ALLOWED',
        'Scaffolding into Global scope is not allowed. Choose an approved project.',
      );
    }
    const project = this._requireProjectByName(projectName);
    const validName = validateSecretName(name);
    const validAllowedOrigins = validateAllowedOrigins(allowedOrigins);
    const validRequestedBy = validateRequestedBy(requestedBy);
    const validRequestNote = validateRequestNote(requestNote);

    if (this._scopeHasName(validName, project.id)) {
      throw new VaultError('CONFLICT', `Secret "${validName}" already exists in this scope.`);
    }

    const totalPending = this.data.secrets.filter((item) => item.status === 'pending').length;
    if (totalPending >= MAX_PENDING_PER_VAULT) {
      throw new VaultError(
        'VALIDATION',
        `Vault pending-secret queue limit (${MAX_PENDING_PER_VAULT}) reached.`,
      );
    }
    const projectPending = this.data.secrets.filter(
      (item) => item.projectId === project.id && item.status === 'pending',
    ).length;
    if (projectPending >= MAX_PENDING_PER_PROJECT) {
      throw new VaultError(
        'VALIDATION',
        `Project pending-secret queue limit (${MAX_PENDING_PER_PROJECT}) reached.`,
      );
    }

    const timestamp = nowIso();
    const secret = {
      id: crypto.randomUUID(),
      name: validName,
      projectId: project.id,
      allowedOrigins: validAllowedOrigins,
      status: 'pending',
      ...(validRequestedBy ? { requestedBy: validRequestedBy } : {}),
      ...(validRequestNote ? { requestNote: validRequestNote } : {}),
      createdAt: timestamp,
      updatedAt: timestamp,
    };
    const previousUpdatedAt = this.data.updatedAt;
    this.data.secrets.push(secret);
    try {
      await this._persist();
    } catch (error) {
      this.data.secrets = this.data.secrets.filter((item) => item.id !== secret.id);
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return { project: project.name, secret: publicSecret(secret) };
  }

  async updateSecret(id, patch = {}) {
    this._assertUnlocked();
    const secret = this._findSecretById(id);
    const wasPending = secret.status === 'pending';

    const nextName = patch.name !== undefined ? validateSecretName(patch.name) : secret.name;
    const nextProjectId =
      patch.projectId !== undefined ? this._validateProjectId(patch.projectId) : secret.projectId;
    const nextAllowedOrigins =
      patch.allowedOrigins !== undefined
        ? validateAllowedOrigins(patch.allowedOrigins)
        : Array.isArray(secret.allowedOrigins)
          ? secret.allowedOrigins
          : [];
    const valueProvided = patch.value !== undefined;
    const shapeChanged = nextName !== secret.name || nextProjectId !== secret.projectId;
    const metadataChanged =
      shapeChanged || !sameOrigins(nextAllowedOrigins, secret.allowedOrigins ?? []);

    if (!valueProvided && !metadataChanged) return publicSecret(secret);

    if (shapeChanged && this._scopeHasName(nextName, nextProjectId, secret.id)) {
      throw new VaultError('CONFLICT', `Secret "${nextName}" already exists in this scope.`);
    }

    // A name or project change changes the AAD, so ready entries need fresh
    // ciphertext. Pending entries have no ciphertext until a value promotes them.
    const nextValue = valueProvided
      ? validateValue(patch.value)
      : shapeChanged && !wasPending
        ? this._decryptSecret(secret)
        : null;
    const secretIndex = this.data.secrets.indexOf(secret);
    const backup = { ...secret };
    const previousUpdatedAt = this.data.updatedAt;
    secret.name = nextName;
    secret.projectId = nextProjectId;
    secret.allowedOrigins = nextAllowedOrigins;
    if (valueProvided) {
      secret.status = 'ready';
      delete secret.requestedBy;
      delete secret.requestNote;
      Object.assign(secret, this._encryptSecret(secret, nextValue));
    } else if (!wasPending && shapeChanged) {
      Object.assign(secret, this._encryptSecret(secret, nextValue));
    }
    secret.updatedAt = nowIso();
    try {
      await this._persist();
    } catch (error) {
      this.data.secrets[secretIndex] = backup;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return publicSecret(secret);
  }

  async deleteSecret(id) {
    this._assertUnlocked();
    const secret = this._findSecretById(id);
    const previousSecrets = this.data.secrets;
    const previousUpdatedAt = this.data.updatedAt;
    this.data.secrets = this.data.secrets.filter((item) => item.id !== secret.id);
    try {
      await this._persist();
    } catch (error) {
      this.data.secrets = previousSecrets;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    delete this.usage.secrets[secret.id];
    return { deleted: true };
  }

  /**
   * Decrypts one secret for the browser-only reveal route. The daemon gates
   * this method behind a fresh, single-use step-up token; the MCP surface never
   * calls it and there is no retrieve-by-name equivalent.
   */
  revealSecretById(id) {
    this._assertUnlocked();
    const secret = this._findSecretById(id);
    this._assertSecretReady(secret);
    const value = this._decryptSecret(secret);
    return { id: secret.id, name: secret.name, projectId: secret.projectId, value };
  }

  /**
   * Decrypts only for one request to an origin explicitly allowed on the secret.
   */
  resolveForUse(projectName, secretName, targetOrigin) {
    this._assertUnlocked();
    const { secret, project, scope } = this.resolveSecret(projectName, secretName);
    this._assertSecretReady(secret);
    const allowedOrigins = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [];
    if (!allowedOrigins.includes(targetOrigin)) {
      throw new VaultError(
        'DESTINATION_NOT_ALLOWED',
        `Secret "${secret.name}" is not allowed for that destination. Add its origin in the web UI first.`,
      );
    }
    const value = this._decryptSecret(secret);
    this.markSecretUsed(secret.id);
    return { project, name: secret.name, scope, value };
  }

  /**
   * Atomically authorizes, decrypts, and records usage for multiple secrets
   * targeting one origin. If any secret fails existence or origin checks,
   * no secret is decrypted and no usage timestamp is recorded.
   */
  resolveManyForUse(projectName, secretNames, targetOrigin) {
    this._assertUnlocked();
    if (!Array.isArray(secretNames) || secretNames.length === 0) {
      throw new VaultError('VALIDATION', 'At least one secret name is required.');
    }
    if (secretNames.length > MAX_REQUEST_SECRETS) {
      throw new VaultError(
        'VALIDATION',
        `At most ${MAX_REQUEST_SECRETS} secrets are allowed per request.`,
      );
    }
    const uniqueNames = [];
    const seen = new Set();
    for (const rawName of secretNames) {
      if (typeof rawName !== 'string' || !rawName) {
        throw new VaultError('VALIDATION', 'Each secret name must be a non-empty string.');
      }
      if (!seen.has(rawName)) {
        seen.add(rawName);
        uniqueNames.push(rawName);
      }
    }

    // Phase 1: atomic authorization across all requested secrets.
    const resolvedEntries = [];
    for (const secretName of uniqueNames) {
      const { secret, project, scope } = this.resolveSecret(projectName, secretName);
      this._assertSecretReady(secret);
      const allowedOrigins = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [];
      if (!allowedOrigins.includes(targetOrigin)) {
        throw new VaultError(
          'DESTINATION_NOT_ALLOWED',
          `Secret "${secret.name}" is not allowed for that destination. Add its origin in the web UI first.`,
        );
      }
      resolvedEntries.push({ secret, project, scope });
    }

    // Phase 2: decrypt all authorized secrets before mutating any usage state.
    const values = new Map();
    try {
      for (const { secret } of resolvedEntries) {
        values.set(secret.name, this._decryptSecret(secret));
      }
    } catch (error) {
      values.clear();
      throw error;
    }

    // Phase 3: record usage only after all authorizations and decryptions succeed.
    for (const { secret } of resolvedEntries) {
      this.markSecretUsed(secret.id);
    }

    return {
      project: resolvedEntries[0]?.project ?? null,
      secrets: resolvedEntries.map(({ secret, scope }) => ({
        id: secret.id,
        name: secret.name,
        scope,
      })),
      values,
    };
  }

  /**
   * Resolves project scope first, then global scope. A null/undefined/"global"
   * project name resolves Global secrets only.
   */
  resolveSecret(projectName, secretName) {
    this._assertUnlocked();
    const globalOnly = Vault._isGlobalScope(projectName);
    const project = globalOnly ? null : this._requireProjectByName(projectName);
    const validName = validateSecretName(secretName);
    let secret = null;
    let scope = 'global';
    if (!globalOnly) {
      secret = this.data.secrets.find(
        (item) => item.projectId === project.id && item.name === validName,
      );
      scope = 'project';
    }
    if (!secret) {
      secret = this.data.secrets.find(
        (item) => item.projectId === null && item.name === validName,
      );
      scope = 'global';
    }
    if (!secret) {
      throw new VaultError(
        'NOT_FOUND',
        globalOnly
          ? `Secret "${validName}" was not found in the global scope.`
          : `Secret "${validName}" was not found in project "${project.name}" or global scope.`,
      );
    }
    return { secret, project, scope };
  }

  /**
   * Agent-facing listing: names and scope only, for one project plus global.
   * A null/undefined/"global" project name lists Global secrets only.
   */
  listForAgent(projectName) {
    this._assertUnlocked();
    const globalOnly = Vault._isGlobalScope(projectName);
    const project = globalOnly ? null : this._requireProjectByName(projectName);
    const items = this.data.secrets
      .filter((secret) =>
        globalOnly
          ? secret.projectId === null
          : secret.projectId === project.id || secret.projectId === null,
      )
      .map((secret) => {
        const entry = {
          name: secret.name,
          scope: secret.projectId === null ? 'global' : 'project',
        };
        if (secret.status === 'pending') {
          entry.status = 'pending';
          if (secret.requestedBy) entry.requestedBy = secret.requestedBy;
          if (secret.requestNote) entry.requestNote = secret.requestNote;
        }
        return entry;
      })
      .sort((a, b) => a.name.localeCompare(b.name) || a.scope.localeCompare(b.scope));
    return { project: project ? project.name : null, secrets: items };
  }

  /* ---------------------------------------------------------------- */
  /* Agent tokens                                                     */
  /* ---------------------------------------------------------------- */

  _validateAgentProjects(projects) {
    if (projects === undefined || projects === null) return [];
    if (!Array.isArray(projects)) {
      throw new VaultError('VALIDATION', 'Agent projects must be a list of project ids.');
    }
    const ids = [];
    for (const id of projects) {
      if (typeof id !== 'string' || !this._findProject(id)) {
        throw new VaultError('VALIDATION', 'Agent projects must reference existing projects.');
      }
      if (!ids.includes(id)) ids.push(id);
    }
    return ids;
  }

  async createAgent({ name, projects = [] }) {
    this._assertUnlocked();
    const validName = validateAgentName(name);
    const projectIds = this._validateAgentProjects(projects);
    const { token, tokenId, tokenHash } = generateAgentToken();
    const agent = {
      id: crypto.randomUUID(),
      tokenId,
      tokenHash,
      name: validName,
      projects: projectIds,
      createdAt: nowIso(),
      revokedAt: null,
    };
    const previousUpdatedAt = this.data.updatedAt;
    this.data.agents.push(agent);
    try {
      await this._persist();
    } catch (error) {
      this.data.agents = this.data.agents.filter((item) => item.id !== agent.id);
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return { agent: publicAgent(agent, this.usage), token };
  }

  async updateAgentProjects(id, projects) {
    this._assertUnlocked();
    const agent = this.data.agents.find((item) => item.id === id);
    if (!agent) throw new VaultError('NOT_FOUND', 'Agent was not found.');
    const nextProjects = this._validateAgentProjects(projects);
    const previousProjects = agent.projects;
    const previousUpdatedAt = this.data.updatedAt;
    agent.projects = nextProjects;
    try {
      await this._persist();
    } catch (error) {
      agent.projects = previousProjects;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return publicAgent(agent, this.usage);
  }

  async revokeAgent(id) {
    this._assertUnlocked();
    const agent = this.data.agents.find((item) => item.id === id);
    if (!agent) throw new VaultError('NOT_FOUND', 'Agent was not found.');
    const previousRevokedAt = agent.revokedAt;
    const previousUpdatedAt = this.data.updatedAt;
    if (!agent.revokedAt) agent.revokedAt = nowIso();
    try {
      await this._persist();
    } catch (error) {
      agent.revokedAt = previousRevokedAt;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    return publicAgent(agent, this.usage);
  }

  async deleteAgent(id) {
    this._assertUnlocked();
    const found = this.data.agents.some((item) => item.id === id);
    if (!found) throw new VaultError('NOT_FOUND', 'Agent was not found.');
    const previousAgents = this.data.agents;
    const previousUpdatedAt = this.data.updatedAt;
    this.data.agents = this.data.agents.filter((item) => item.id !== id);
    try {
      await this._persist();
    } catch (error) {
      this.data.agents = previousAgents;
      this.data.updatedAt = previousUpdatedAt;
      throw error;
    }
    delete this.usage.agents[id];
    return { deleted: true };
  }

  authorizeAgentToken(headerValue) {
    this._assertUnlocked();
    const parsed = parseAgentToken(headerValue);
    if (!parsed) {
      throw new VaultError(
        'AGENT_UNAUTHORIZED',
        'A valid agent token is required. Create one in the Secrets UI (Agents).',
      );
    }
    const agent = this.data.agents.find((item) => item.tokenId === parsed.tokenId);
    const expected = agent?.tokenHash ?? '';
    const actual = hashToken(parsed.secret);
    const matches = constantTimeEqual(actual, expected);
    if (!agent || !matches) {
      throw new VaultError(
        'AGENT_UNAUTHORIZED',
        'The agent token is invalid. Create a new token in the Secrets UI (Agents).',
      );
    }
    if (agent.revokedAt) {
      throw new VaultError(
        'AGENT_UNAUTHORIZED',
        'This agent token has been revoked. Create a new token in the Secrets UI (Agents).',
      );
    }
    return agent;
  }

  /**
   * Global-only calls are allowed for every valid token. A specific non-global
   * project is allowed only when it is in the agent's approved list.
   */
  assertAgentProject(agent, projectName) {
    this._assertUnlocked();
    if (Vault._isGlobalScope(projectName)) {
      return { globalOnly: true, project: null };
    }
    const project = this._requireProjectByName(projectName);
    if (!Array.isArray(agent.projects) || !agent.projects.includes(project.id)) {
      throw new VaultError(
        'PROJECT_NOT_ALLOWED',
        `Agent "${agent.name}" is not allowed to use project "${project.name}".`,
      );
    }
    return { globalOnly: false, project };
  }
}

function wrapAad(vaultId, method) {
  return `secrets-manager:v1:${vaultId}:master:${method}`;
}
