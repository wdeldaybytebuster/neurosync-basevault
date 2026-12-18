import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { atomicWrite } from './fsutil.mjs';

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const MCP_PATH = path.join(APP_ROOT, 'src', 'mcp.mjs');
export const TOKEN_PLACEHOLDER = '<PASTE_YOUR_SVA_TOKEN_HERE>';

export const HARNESSES = {
  opencode: {
    label: 'OpenCode',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart OpenCode, or reload its window, to load the server.',
  },
  claude: {
    label: 'Claude Code',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Claude Code to load the server.',
  },
  cursor: {
    label: 'Cursor',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Cursor to load the server.',
  },
  antigravity: {
    label: 'Antigravity',
    aliases: ['agy'],
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Antigravity (or start a new agy session) to load the server.',
  },
  windsurf: {
    label: 'Windsurf',
    scopes: ['user'],
    format: 'json',
    next: 'Restart Windsurf to load the server.',
  },
  cline: {
    label: 'Cline',
    scopes: ['user'],
    format: 'json',
    next: 'Reload VS Code to load the server.',
  },
  roo: {
    label: 'Roo Code',
    scopes: ['user'],
    format: 'json',
    next: 'Reload VS Code to load the server.',
  },
  codex: {
    label: 'Codex CLI',
    scopes: ['user', 'project'],
    format: 'toml',
    next: 'Restart Codex CLI to load the server.',
  },
  freebuff: {
    label: 'Freebuff',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Freebuff, or start a new session, to load the server.',
  },
  qwen: {
    label: 'Qwen Code',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Qwen Code to load the server.',
  },
  vscode: {
    label: 'VS Code / GitHub Copilot',
    aliases: ['copilot'],
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Reload the VS Code window to load the server.',
  },
  zed: {
    label: 'Zed',
    scopes: ['user', 'project'],
    format: 'json',
    next: 'Restart Zed to load the server.',
  },
  generic: {
    label: 'Generic MCP client',
    scopes: [],
    format: 'json',
    next: 'Add the snippet to your MCP client configuration, then restart it.',
  },
};

export const HARNESS_IDS = Object.keys(HARNESSES);

export const HARNESS_ALIASES = Object.freeze({ agy: 'antigravity', copilot: 'vscode' });

export function normalizeHarness(name) {
  if (typeof name !== 'string') return name;
  const lower = name.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(HARNESSES, lower)) return lower;
  if (Object.prototype.hasOwnProperty.call(HARNESS_ALIASES, lower)) return HARNESS_ALIASES[lower];
  return name;
}

function homeDir(env = process.env) {
  return env.HOME || os.homedir();
}

function xdgConfigDir(env = process.env) {
  return env.XDG_CONFIG_HOME || path.join(homeDir(env), '.config');
}

function expandUser(value, env = process.env) {
  if (value === '~') return homeDir(env);
  if (value.startsWith(`~${path.sep}`) || value.startsWith('~/')) {
    return path.join(homeDir(env), value.slice(2));
  }
  return path.resolve(value);
}

function vscodeStorageCandidates(env = process.env) {
  const home = homeDir(env);
  const roots = [];
  if (process.platform === 'darwin') {
    roots.push(path.join(home, 'Library', 'Application Support', 'Code', 'User', 'globalStorage'));
    roots.push(
      path.join(home, 'Library', 'Application Support', 'Code - Insiders', 'User', 'globalStorage'),
    );
    roots.push(path.join(home, 'Library', 'Application Support', 'VSCodium', 'User', 'globalStorage'));
  } else if (process.platform === 'win32') {
    const appData = env.APPDATA || path.join(home, 'AppData', 'Roaming');
    roots.push(path.join(appData, 'Code', 'User', 'globalStorage'));
    roots.push(path.join(appData, 'Code - Insiders', 'User', 'globalStorage'));
    roots.push(path.join(appData, 'VSCodium', 'User', 'globalStorage'));
  } else {
    roots.push(path.join(xdgConfigDir(env), 'Code', 'User', 'globalStorage'));
    roots.push(path.join(xdgConfigDir(env), 'Code - Insiders', 'User', 'globalStorage'));
    roots.push(path.join(xdgConfigDir(env), 'VSCodium', 'User', 'globalStorage'));
  }
  return roots;
}

function existingOrFirst(candidates) {
  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.F_OK);
      return candidate;
    } catch {
      // Keep looking.
    }
  }
  return candidates[0] ?? null;
}

/**
 * Resolves the config file a harness expects for a scope. `undefined` means the
 * harness has no project-level file. Throws when the harness is not installed
 * and no explicit path was supplied.
 */
export function defaultConfigPath(harness, scope, { env = process.env, cwd = process.cwd() } = {}) {
  const id = normalizeHarness(harness);
  const home = homeDir(env);
  switch (id) {
    case 'opencode': {
      if (scope === 'project') return path.join(cwd, 'opencode.json');
      return path.join(xdgConfigDir(env), 'opencode', 'opencode.json');
    }
    case 'claude': {
      if (scope === 'project') return path.join(cwd, '.mcp.json');
      return path.join(home, '.claude.json');
    }
    case 'cursor': {
      if (scope === 'project') return path.join(cwd, '.cursor', 'mcp.json');
      return path.join(home, '.cursor', 'mcp.json');
    }
    case 'antigravity': {
      if (scope === 'project') return path.join(cwd, '.agents', 'mcp_config.json');
      return existingOrFirst([
        path.join(home, '.gemini', 'config', 'mcp_config.json'),
        path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
      ]);
    }
    case 'windsurf':
      return path.join(home, '.codeium', 'windsurf', 'mcp_config.json');
    case 'cline': {
      const candidates = vscodeStorageCandidates(env).map((root) =>
        path.join(root, 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'),
      );
      candidates.push(path.join(home, '.cline', 'data', 'settings', 'cline_mcp_settings.json'));
      return existingOrFirst(candidates);
    }
    case 'roo': {
      const candidates = vscodeStorageCandidates(env).map((root) =>
        path.join(root, 'rooveterinaryinc.roo-cline', 'settings', 'mcp_settings.json'),
      );
      return existingOrFirst(candidates);
    }
    case 'codex': {
      if (scope === 'project') return path.join(cwd, '.codex', 'config.toml');
      return path.join(home, '.codex', 'config.toml');
    }
    case 'freebuff': {
      if (scope === 'project') return path.join(cwd, '.agents', 'mcp.json');
      return path.join(home, '.agents', 'mcp.json');
    }
    case 'qwen': {
      if (scope === 'project') return path.join(cwd, '.qwen', 'settings.json');
      return path.join(home, '.qwen', 'settings.json');
    }
    case 'vscode': {
      if (scope === 'project') return path.join(cwd, '.mcp.json');
      return path.join(env.COPILOT_HOME || path.join(home, '.copilot'), 'mcp-config.json');
    }
    case 'zed': {
      if (scope === 'project') return path.join(cwd, '.zed', 'settings.json');
      return path.join(xdgConfigDir(env), 'zed', 'settings.json');
    }
    default:
      return null;
  }
}

function parseBoolean(value, label) {
  if (value === undefined) return true;
  if (value === '0' || value === 'false') return false;
  if (value === '1' || value === 'true') return true;
  throw new Error(`${label} must be 0, 1, false, or true.`);
}

export function parseConnectArgs(args, { env = process.env } = {}) {
  const options = { scope: 'user', verify: parseBoolean(env.SECRETS_CONNECT_VERIFY, 'SECRETS_CONNECT_VERIFY') };
  const positionals = [];
  const expanded = [];
  for (const arg of args) {
    if (arg.startsWith('--') && arg.includes('=')) {
      const index = arg.indexOf('=');
      expanded.push(arg.slice(0, index), arg.slice(index + 1));
    } else {
      expanded.push(arg);
    }
  }
  for (let i = 0; i < expanded.length; i += 1) {
    const arg = expanded[i];
    if (arg === '--token') {
      if (i + 1 >= expanded.length) throw new Error('--token requires a value.');
      options.token = expanded[++i];
    } else if (arg === '--token-file') {
      if (i + 1 >= expanded.length) throw new Error('--token-file requires a path.');
      options.tokenFile = expanded[++i];
    } else if (arg === '--scope') {
      if (i + 1 >= expanded.length) throw new Error('--scope requires user or project.');
      options.scope = expanded[++i];
    } else if (arg === '--path') {
      if (i + 1 >= expanded.length) throw new Error('--path requires a file path.');
      options.path = expanded[++i];
    } else if (arg === '--format') {
      if (i + 1 >= expanded.length) throw new Error('--format requires json, toml, or yaml.');
      options.format = expanded[++i];
    } else if (arg === '--print') {
      options.print = true;
    } else if (arg === '--with-token') {
      options.withToken = true;
    } else if (arg === '--no-verify') {
      options.verify = false;
    } else if (arg === '--list') {
      options.list = true;
    } else if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  options.harness = positionals[0] ? normalizeHarness(positionals[0]) : null;
  if (positionals.length > 1) throw new Error(`Unexpected argument: ${positionals[1]}`);
  if (!['user', 'project'].includes(options.scope)) {
    throw new Error('--scope must be user or project.');
  }
  if (options.format && !['json', 'toml', 'yaml'].includes(options.format)) {
    throw new Error('--format must be json, toml, or yaml.');
  }
  return options;
}

export function validateToken(value) {
  const token = String(value ?? '').trim();
  if (!token) {
    throw new Error(
      'An agent token is required. Issue one in the Secrets UI under Agents, then pass it with --token, --token-file, or SECRETS_AGENT_TOKEN.',
    );
  }
  if (/[\s\u0000-\u001f\u007f]/.test(token)) {
    throw new Error('The agent token must not contain whitespace or control characters.');
  }
  if (token.length > 512) throw new Error('The agent token is too long.');
  return token;
}

function readStdin() {
  return new Promise((resolve) => {
    let value = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      value += chunk;
    });
    process.stdin.on('end', () => resolve(value.trim()));
    process.stdin.resume();
  });
}

function promptHidden(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
      readStdin().then(resolve, reject);
      return;
    }
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    process.stderr.write(promptText);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    let settled = false;
    const cleanup = () => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
      process.stderr.write('\n');
    };
    const onData = (chunk) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n') {
          cleanup();
          resolve(value);
          return;
        }
        if (char === '\u0003') {
          cleanup();
          reject(new Error('Cancelled.'));
          return;
        }
        if (char === '\u007f' || char === '\b') {
          value = value.slice(0, -1);
        } else if (char >= ' ') {
          value += char;
        }
      }
    };
    stdin.on('data', onData);
  });
}

function cleanConnectEnv(env = process.env) {
  const cleaned = { ...env };
  delete cleaned.SECRETS_AGENT_TOKEN;
  return cleaned;
}

export async function resolveToken(options, { env = process.env } = {}) {
  if (options.token !== undefined && options.tokenFile !== undefined) {
    throw new Error('Use either --token or --token-file, not both.');
  }
  if (options.print && !options.withToken) {
    return TOKEN_PLACEHOLDER;
  }
  if (options.token !== undefined) return validateToken(options.token);
  if (options.tokenFile !== undefined) {
    const file = expandUser(options.tokenFile, env);
    let value;
    let handle = null;
    try {
      handle = await fsp.open(file, 'r');
      const stat = await handle.stat();
      if (!stat.isFile()) {
        throw new Error(`Token path ${file} is not a regular file.`);
      }
      if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
        const mode = `0${(stat.mode & 0o777).toString(8).padStart(3, '0')}`;
        throw new Error(
          `Refusing to read token file ${file} with mode ${mode}; set permissions to 0600 (chmod 600 ${file}).`,
        );
      }
      value = await handle.readFile('utf8');
    } catch (error) {
      if (error?.message?.startsWith('Refusing to read token file') || error?.message?.startsWith('Token path ')) {
        throw error;
      }
      throw new Error(`Cannot read the token file ${file}.`);
    } finally {
      if (handle) await handle.close().catch(() => {});
    }
    return validateToken(value);
  }
  if (env.SECRETS_AGENT_TOKEN) return validateToken(env.SECRETS_AGENT_TOKEN);
  if (options.print) return TOKEN_PLACEHOLDER;
  return validateToken(await promptHidden('Agent token (input hidden): '));
}

export function buildMcpEntry(
  harness,
  { token, nodePath = process.execPath, mcpPath = MCP_PATH, dataDir = process.env.SECRETS_DATA_DIR } = {},
) {
  const id = normalizeHarness(harness);
  const environment = { SECRETS_AGENT_TOKEN: validateToken(token) };
  if (dataDir) environment.SECRETS_DATA_DIR = path.resolve(dataDir);
  if (id === 'opencode') {
    return {
      type: 'local',
      command: [nodePath, mcpPath],
      environment,
      enabled: true,
    };
  }
  if (id === 'claude') {
    return {
      type: 'stdio',
      command: nodePath,
      args: [mcpPath],
      env: environment,
    };
  }
  if (id === 'codex') {
    return {
      command: nodePath,
      args: [mcpPath],
      env: environment,
    };
  }
  if (id === 'vscode') {
    return {
      type: 'stdio',
      command: nodePath,
      args: [mcpPath],
      env: environment,
    };
  }
  // freebuff, qwen, and zed all use { command, args, env }.
  return {
    command: nodePath,
    args: [mcpPath],
    env: environment,
  };
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function looksLikeServer(value) {
  return isObject(value) && (Array.isArray(value.command) || typeof value.command === 'string');
}

function opencodeVersion(env) {
  const result = spawnSync('opencode', ['--version'], {
    encoding: 'utf8',
    timeout: 2500,
    env: cleanConnectEnv(env),
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (result.error || result.status !== 0) return null;
  const match = String(result.stdout).match(/(\d+)\.(\d+)\.(\d+)/);
  return match ? match[0] : null;
}

export function detectOpencodeMode(doc, { env = process.env } = {}) {
  const version = opencodeVersion(env);
  if (version) {
    const major = Number(version.split('.')[0]);
    if (Number.isInteger(major)) return major >= 2 ? 'v2' : 'v1';
  }
  if (isObject(doc?.mcp?.servers)) return 'v2';
  if (isObject(doc?.mcp) && Object.values(doc.mcp).some(looksLikeServer)) return 'v1';
  return 'v2';
}

export function mergeJsonConfig(harness, existingText, entry, { opencodeMode = 'v2' } = {}) {
  const id = normalizeHarness(harness);
  let doc = {};
  if (existingText && existingText.trim()) {
    try {
      doc = JSON.parse(existingText);
    } catch (error) {
      throw new Error(`The existing configuration is not valid JSON: ${error.message}`);
    }
  }
  if (!isObject(doc)) throw new Error('The existing configuration root must be a JSON object.');

  if (id === 'zed') {
    if (!isObject(doc.context_servers)) doc.context_servers = {};
    doc.context_servers.secrets = entry;
  } else if (id === 'opencode') {
    if (!isObject(doc.mcp)) doc.mcp = {};
    if (opencodeMode === 'v1') {
      doc.mcp.secrets = entry;
    } else {
      if (!isObject(doc.mcp.servers)) doc.mcp.servers = {};
      doc.mcp.servers.secrets = entry;
    }
  } else {
    if (!isObject(doc.mcpServers)) doc.mcpServers = {};
    doc.mcpServers.secrets = entry;
  }
  return `${JSON.stringify(doc, null, 2)}\n`;
}

export function tomlString(value) {
  return `"${String(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')}"`;
}

export function buildCodexBlock({
  token,
  nodePath = process.execPath,
  mcpPath = MCP_PATH,
  dataDir = process.env.SECRETS_DATA_DIR,
} = {}) {
  const envParts = [`SECRETS_AGENT_TOKEN = ${tomlString(validateToken(token))}`];
  if (dataDir) envParts.push(`SECRETS_DATA_DIR = ${tomlString(path.resolve(dataDir))}`);
  return [
    '[mcp_servers.secrets]',
    `command = ${tomlString(nodePath)}`,
    `args = [${tomlString(mcpPath)}]`,
    `env = { ${envParts.join(', ')} }`,
  ].join('\n');
}

const SECRETS_TOML_HEADER =
  /^\s*\[\s*mcp_servers\s*\.\s*(?:"secrets"|'secrets'|secrets)\s*(?:\.[^\]]*)?\]\s*(?:#.*)?$/;
const ANY_TOML_HEADER = /^\s*\[/;

export function upsertTomlServer(existingText, block) {
  const text = existingText ?? '';
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text === '' ? [] : text.split(/\r?\n/);
  const ranges = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (!SECRETS_TOML_HEADER.test(lines[i])) continue;
    const start = i;
    let end = i + 1;
    while (end < lines.length && !ANY_TOML_HEADER.test(lines[end])) end += 1;
    ranges.push([start, end]);
    i = end - 1;
  }

  const blockLines = block.split('\n');
  let output;
  if (ranges.length === 0) {
    const trimmed = text.replace(/\s+$/, '');
    output = trimmed ? `${trimmed}${eol}${eol}${block}${eol}` : `${block}${eol}`;
  } else {
    const out = [];
    let cursor = 0;
    ranges.forEach(([start, end], index) => {
      out.push(...lines.slice(cursor, start));
      if (index === 0) out.push(...blockLines);
      cursor = end;
    });
    out.push(...lines.slice(cursor));
    output = `${out.join(eol).replace(/\s+$/, '')}${eol}`;
  }
  return output;
}

function yamlScalar(value) {
  return JSON.stringify(String(value));
}

export function buildSnippet(harness, entry, { format } = {}) {
  const id = normalizeHarness(harness);
  const resolvedFormat = format ?? HARNESSES[id]?.format ?? 'json';
  if (id === 'codex') {
    return `${buildCodexBlock({ token: entry.env.SECRETS_AGENT_TOKEN, nodePath: entry.command, dataDir: entry.env.SECRETS_DATA_DIR })}\n`;
  }
  if (id === 'zed') {
    return `${JSON.stringify({ context_servers: { secrets: entry } }, null, 2)}\n`;
  }
  if (id === 'opencode') {
    return `${JSON.stringify({ mcp: { servers: { secrets: entry } } }, null, 2)}\n`;
  }
  if (resolvedFormat === 'toml') {
    return `${buildCodexBlock({
      token: entry.env.SECRETS_AGENT_TOKEN,
      nodePath: entry.command ?? entry.command?.[0],
      dataDir: entry.env?.SECRETS_DATA_DIR,
    })}\n`;
  }
  if (resolvedFormat === 'yaml') {
    const lines = [
      'mcpServers:',
      '  secrets:',
      `    command: ${yamlScalar(entry.command)}`,
      '    args:',
      ...(entry.args ?? []).map((arg) => `      - ${yamlScalar(arg)}`),
    ];
    if (entry.env) {
      lines.push('    env:');
      for (const [key, value] of Object.entries(entry.env)) {
        lines.push(`      ${key}: ${yamlScalar(value)}`);
      }
    }
    return `${lines.join('\n')}\n`;
  }
  return `${JSON.stringify({ mcpServers: { secrets: entry } }, null, 2)}\n`;
}

function backupName(file) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  return `${file}.bak-${stamp}-${process.pid}`;
}

async function writeTarget(file) {
  try {
    return await fsp.realpath(file);
  } catch {
    return file;
  }
}

async function restore(file, original, existed) {
  try {
    if (existed) await atomicWrite(file, original, { mode: 0o600 });
    else await fsp.rm(file, { force: true });
  } catch {
    // The caller reports the verification error; restoration is best effort.
  }
}

export function verifyMcpServer({
  token,
  nodePath = process.execPath,
  mcpPath = MCP_PATH,
  dataDir = process.env.SECRETS_DATA_DIR,
  env = process.env,
  timeoutMs = 5000,
} = {}) {
  return new Promise((resolve, reject) => {
    const childEnv = { ...env, SECRETS_AGENT_TOKEN: validateToken(token) };
    if (dataDir) childEnv.SECRETS_DATA_DIR = path.resolve(dataDir);
    const child = spawn(nodePath, [mcpPath], {
      env: childEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.kill();
      if (error) reject(error);
      else resolve(true);
    };
    const timer = setTimeout(() => {
      finish(
        new Error(
          `The MCP server did not respond within ${timeoutMs} ms.${stderr ? ` ${stderr.trim()}` : ''}`,
        ),
      );
    }, timeoutMs);
    timer.unref?.();
    child.on('error', (error) => finish(error));
    child.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk.toString()).slice(-800);
    });
    let buffer = '';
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
        if (message.id === 1) {
          child.stdin.write(
            `${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`,
          );
          child.stdin.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`,
          );
        } else if (message.id === 2) {
          const names = (message.result?.tools ?? []).map((tool) => tool.name);
          const expected = [
            'git_clone',
            'list_secrets',
            'lock_vault',
            'scaffold_secret',
            'use_secret_http',
            'vault_status',
          ];
          if (!expected.every((name) => names.includes(name))) {
            finish(new Error(`The MCP server did not advertise the expected tools: ${names.join(', ')}`));
            return;
          }
          finish(null);
        }
      }
    });
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'secrets-connect', version: '3.1.0' },
        },
      })}\n`,
    );
  });
}

function printHarnessList({ env = process.env, cwd = process.cwd() } = {}) {
  console.log('Harness            Scopes          Default user configuration');
  for (const id of HARNESS_IDS) {
    const harness = HARNESSES[id];
    if (id === 'generic') continue;
    const display = harness.aliases?.length ? `${id} (${harness.aliases.join(', ')})` : id;
    const file = defaultConfigPath(id, 'user', { env, cwd });
    console.log(
      `${display.padEnd(18)} ${harness.scopes.join(', ').padEnd(15)} ${file ?? '(use --path)'}`,
    );
  }
  console.log('generic            (print / --path) --print --format json|toml|yaml');
}

export async function ensureGitExclude(targetFile, { env = process.env } = {}) {
  const gitEnv = cleanConnectEnv(env);
  const dir = path.dirname(targetFile);
  const topRes = spawnSync('git', ['rev-parse', '--show-toplevel'], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 2500,
    env: gitEnv,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (topRes.error || topRes.status !== 0) {
    return { excluded: false, reason: 'not-git' };
  }
  const repoRootRaw = String(topRes.stdout || '').trim();
  if (!repoRootRaw) return { excluded: false, reason: 'not-git' };

  const repoRoot = await fsp.realpath(repoRootRaw).catch(() => path.resolve(repoRootRaw));
  const resolvedTarget = await fsp.realpath(targetFile).catch(() => path.resolve(targetFile));
  const rel = path.relative(repoRoot, resolvedTarget);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return { excluded: false, reason: 'outside-repo' };
  }
  const pattern = rel.split(path.sep).join('/');

  const ignoredRes = spawnSync('git', ['check-ignore', '-q', '--', pattern], {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: 2500,
    env: gitEnv,
    stdio: ['ignore', 'ignore', 'ignore'],
  });
  if (!ignoredRes.error && ignoredRes.status === 0) {
    return { excluded: false, alreadyIgnored: true, pattern };
  }

  const excludePathRes = spawnSync('git', ['rev-parse', '--git-path', 'info/exclude'], {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: 2500,
    env: gitEnv,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (excludePathRes.error || excludePathRes.status !== 0) {
    return { excluded: false, reason: 'no-exclude-path' };
  }
  const excludeRel = String(excludePathRes.stdout || '').trim();
  if (!excludeRel) return { excluded: false, reason: 'no-exclude-path' };
  const excludeFile = path.isAbsolute(excludeRel)
    ? excludeRel
    : path.resolve(repoRoot, excludeRel);

  const existing = await fsp.readFile(excludeFile, 'utf8').catch(() => '');
  const lines = existing.split(/\r?\n/).map((line) => line.trim());
  if (lines.includes(pattern) || lines.includes(`/${pattern}`)) {
    return { excluded: false, alreadyIgnored: true, pattern };
  }

  await fsp.mkdir(path.dirname(excludeFile), { recursive: true });
  const prefix = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  await fsp.appendFile(excludeFile, `${prefix}${pattern}\n`, 'utf8');
  return { excluded: true, excludeFile, pattern };
}

function printUsage() {
  console.log(`Usage: Secrets connect <harness> [options]

Harnesses: ${HARNESS_IDS.join(', ')} (aliases: agy -> antigravity, copilot -> vscode)

Options:
  --token <sva_...>       Agent token (otherwise --token-file, SECRETS_AGENT_TOKEN, or a hidden prompt)
  --token-file <path>     Read the agent token from a 0600 file
  --scope user|project    Which configuration to update (default: user)
  --path <file>           Override the configuration path
  --print                 Print a snippet (redacted placeholder by default)
  --with-token            Include the real token in --print output
  --format json|toml|yaml Snippet format for --print (generic harness)
  --no-verify             Skip the post-write MCP handshake
  --list                  List supported harnesses and their default paths

The token is never written to logs. Existing MCP servers and unrelated
configuration keys are preserved, and the written file is chmod 0600.`);
}

export async function connectCommand(args, { env = process.env, cwd = process.cwd() } = {}) {
  let options;
  try {
    options = parseConnectArgs(args, { env });
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
    return;
  }
  if (options.help) {
    printUsage();
    return;
  }
  if (options.list) {
    printHarnessList({ env, cwd });
    return;
  }
  if (!options.harness) {
    printUsage();
    process.exitCode = 1;
    return;
  }
  const harness = HARNESSES[options.harness];
  if (!harness) {
    console.error(`Error: unknown harness "${options.harness}". Choose one of: ${HARNESS_IDS.join(', ')}.`);
    process.exitCode = 1;
    return;
  }
  if (options.harness === 'generic' && !options.print && !options.path) {
    console.error(
      'Error: the generic harness is print-only unless --path <file> is provided. Add --print (with --format json|toml|yaml) or --path <file>.',
    );
    process.exitCode = 1;
    return;
  }
  if (options.scope === 'project' && !harness.scopes.includes('project')) {
    console.error(`Error: ${harness.label} has no project-level configuration. Use --scope user.`);
    process.exitCode = 1;
    return;
  }

  let token;
  try {
    token = await resolveToken(options, { env });
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
    return;
  }

  if (options.path) options.path = expandUser(options.path, env);
  let file = options.path ?? defaultConfigPath(options.harness, options.scope, { env, cwd });
  if (options.harness === 'cline' || options.harness === 'roo') {
    if (!options.path && !options.print) {
      const existed = file && fs.existsSync(file);
      if (!existed) {
        console.error(
          `Error: could not find the ${harness.label} MCP settings file. Install the extension or pass --path <file>.`,
        );
        process.exitCode = 1;
        return;
      }
    }
  }
  if (options.harness === 'opencode' && !options.path && !options.print && !file.endsWith('.jsonc')) {
    const jsonc = file.replace(/\.json$/, '.jsonc');
    if (!fs.existsSync(file) && fs.existsSync(jsonc)) {
      console.error(
        `Error: ${jsonc} is JSONC. Use --print and paste the snippet into that file, or point --path at a .json file.`,
      );
      process.exitCode = 1;
      return;
    }
  }
  if (options.path && options.path.endsWith('.jsonc')) {
    console.error(
      'Error: JSONC files are not rewritten because comments would be lost. Use --print and paste the snippet.',
    );
    process.exitCode = 1;
    return;
  }
  if (options.harness === 'zed' && !options.print) {
    const existingZed = await fsp.readFile(file, 'utf8').catch(() => null);
    if (existingZed && existingZed.trim()) {
      try {
        JSON.parse(existingZed);
      } catch {
        console.error(
          `Error: ${file} is JSONC or invalid JSON. Zed settings often contain comments. Use "Secrets connect zed --print" and paste the snippet, or pass --path to a strict JSON file.`,
        );
        process.exitCode = 1;
        return;
      }
    }
  }

  let genericFormat = null;
  if (options.harness === 'generic' && options.path && !options.print) {
    const ext = path.extname(options.path).toLowerCase();
    genericFormat =
      options.format ?? (ext === '.toml' ? 'toml' : ext === '.yaml' || ext === '.yml' ? 'yaml' : 'json');
    if (genericFormat === 'yaml') {
      console.error(
        'Error: YAML files are not merged automatically because comments and anchors would be lost. Use --print --format yaml and paste the snippet.',
      );
      process.exitCode = 1;
      return;
    }
  }

  const entry = buildMcpEntry(options.harness, { token, dataDir: env.SECRETS_DATA_DIR });

  if (options.print) {
    if (token === TOKEN_PLACEHOLDER) {
      if (
        !options.withToken &&
        (options.token !== undefined ||
          options.tokenFile !== undefined ||
          Boolean(env.SECRETS_AGENT_TOKEN))
      ) {
        console.error('Token redacted in --print output; pass --with-token to include the real token.');
      } else {
        console.error('No token supplied; the snippet contains a placeholder.');
      }
    }
    const format = options.format ?? (options.harness === 'generic' ? 'json' : harness.format);
    if (options.harness === 'opencode') {
      const existing = fs.existsSync(file) ? await fsp.readFile(file, 'utf8').catch(() => '') : '';
      let mode = 'v2';
      try {
        mode = detectOpencodeMode(existing ? JSON.parse(existing) : {}, { env });
      } catch {
        mode = detectOpencodeMode({}, { env });
      }
      if (mode === 'v1') {
        console.log(`${JSON.stringify({ mcp: { secrets: entry } }, null, 2)}\n`);
      } else {
        console.log(buildSnippet('opencode', entry));
      }
    } else if (format === 'toml' && options.harness !== 'codex') {
      console.log(
        buildSnippet(options.harness, entry, { format: 'toml' }),
      );
    } else {
      console.log(buildSnippet(options.harness, entry, { format }));
    }
    return;
  }

  const original = await fsp.readFile(file, 'utf8').catch(() => null);
  const existed = original !== null;
  const target = await writeTarget(file);
  await fsp.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  let backup = null;
  if (existed) {
    backup = backupName(target);
    await atomicWrite(backup, original, { mode: 0o600 });
  }

  let content;
  if (options.harness === 'codex' || (options.harness === 'generic' && genericFormat === 'toml')) {
    content = upsertTomlServer(original ?? '', buildCodexBlock({
      token,
      dataDir: env.SECRETS_DATA_DIR,
    }));
  } else {
    let mode = 'v2';
    if (options.harness === 'opencode') {
      let doc = {};
      try {
        doc = original ? JSON.parse(original) : {};
      } catch (error) {
        console.error(`Error: ${file} is not valid JSON: ${error.message}`);
        process.exitCode = 1;
        return;
      }
      mode = detectOpencodeMode(doc, { env });
    }
    content = mergeJsonConfig(options.harness, original ?? '', entry, { opencodeMode: mode });
  }

  try {
    await atomicWrite(target, content, { mode: 0o600 });
    await fsp.chmod(target, 0o600).catch(() => {});
    if (options.verify) {
      await verifyMcpServer({
        token,
        dataDir: env.SECRETS_DATA_DIR,
        env,
      });
    }
  } catch (error) {
    await restore(target, original, existed);
    console.error(`Error: ${error.message}`);
    console.error('The previous configuration was restored.');
    process.exitCode = 1;
    return;
  }

  console.log(`Configured ${harness.label} (${options.scope}): ${file}`);
  if (options.scope === 'project') {
    const excludeResult = await ensureGitExclude(target, { env });
    if (excludeResult.excluded) {
      console.log(`Excluded ${excludeResult.pattern} from git via ${excludeResult.excludeFile}`);
    }
  }
  if (backup) console.log(`Backup: ${backup}`);
  if (options.verify) console.log('Verified: MCP handshake and tools/list succeeded.');
  console.log(harness.next);
}
