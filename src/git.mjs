import { spawn } from 'node:child_process';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  isLiteralLoopback,
  resolveVettedAddress,
  validateOutboundUrl,
} from './outbound.mjs';

/**
 * Askpass helper. Git execs this and reads one line from stdout.
 * The credential arrives on inherited pipes (fd 3 = username, fd 4 = password),
 * so it never appears in argv, in the environment, or in any file on disk.
 */
const ASKPASS_SOURCE = `#!/bin/sh
# Written by the Secrets vault. Contains no credential.
# fd 3 carries the username, fd 4 carries the secret.
case "$1" in
  *sername*) cat <&3 ;;
  *) cat <&4 ;;
esac
`;

const DEFAULT_TIMEOUT_MS = 120000;
const MAX_OUTPUT_CHARS = 6000;

// Environment variables that could redirect git at a different repository,
// config file, or object store. They are dropped before the controlled values
// are applied so an inherited shell cannot weaken the clone.
const STRIPPED_GIT_ENV = [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_INDEX_FILE',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_COMMON_DIR',
  'GIT_NAMESPACE',
  'GIT_CONFIG',
  'GIT_CONFIG_SYSTEM',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_NOSYSTEM',
  'GIT_CONFIG_COUNT',
  'GIT_CONFIG_PARAMETERS',
  'GIT_ASKPASS',
  'GIT_ASKPASS_REQUIRE',
  'GIT_TERMINAL_PROMPT',
  'GIT_ALLOW_PROTOCOL',
  'SECRETS_AGENT_TOKEN',
];

export class GitError extends Error {
  constructor(message, code = 'GIT') {
    super(message);
    this.name = 'GitError';
    this.code = code;
  }
}

function redact(text, secret) {
  if (!secret) return text;
  return String(text).split(secret).join('[REDACTED]');
}

function tail(text) {
  const trimmed = String(text || '').trim();
  return trimmed.length > MAX_OUTPUT_CHARS ? trimmed.slice(-MAX_OUTPUT_CHARS) : trimmed;
}

function friendlyFailure(output) {
  if (/Authentication failed|could not read Username|could not read Password|terminal prompts disabled/i.test(output)) {
    return 'Git rejected the credential. The token may be expired, revoked, or missing access to this repository.';
  }
  if (/Repository not found|repository .* does not exist|not found/i.test(output)) {
    return 'The repository was not found, or the credential has no access to it. Check the URL and the token permissions.';
  }
  if (/could not resolve host|Could not resolve host/i.test(output)) {
    return 'The host could not be resolved. Check the network connection.';
  }
  if (/does not appear to be a git repository/i.test(output)) {
    return 'That URL is not a git repository.';
  }
  if (/redirect|HTTP 3\d\d/i.test(output)) {
    return 'The git remote redirected to another origin. Redirects are disabled for security; use the final URL.';
  }
  return 'git clone failed.';
}

/**
 * Builds the isolated environment git runs under. System and user config are
 * replaced by an empty per-clone file; HOME and XDG paths point into the temp
 * workspace so a malicious dotfile cannot inject `url.insteadOf` or hooks.
 * GIT_ALLOW_PROTOCOL is https, widened to include http only for a literal
 * loopback remote.
 */
export function buildGitEnv(workspace, baseEnv = process.env, { allowHttp = false } = {}) {
  const env = { ...baseEnv };
  for (const key of STRIPPED_GIT_ENV) delete env[key];
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: path.join(workspace, 'gitconfig'),
    HOME: path.join(workspace, 'home'),
    XDG_CONFIG_HOME: path.join(workspace, 'xdg'),
    GIT_ASKPASS: path.join(workspace, 'askpass.sh'),
    GIT_ASKPASS_REQUIRE: 'force',
    GIT_TERMINAL_PROMPT: '0',
    GIT_ALLOW_PROTOCOL: allowHttp ? 'https:http' : 'https',
  });
  return env;
}

/** The exact argv passed to git: no credential helper, no redirects. */
export function buildGitArgs({
  target,
  username = 'x-access-token',
  branch,
  depth,
  destination,
}) {
  return [
    '-c', 'credential.helper=',
    '-c', 'http.followRedirects=false',
    '-c', `credential.username=${username}`,
    'clone',
    ...(depth ? ['--depth', String(depth)] : []),
    ...(branch ? ['--branch', branch] : []),
    '--',
    target.toString(),
    destination,
  ];
}

async function prepareDestination(destination, forbiddenRoots) {
  if (typeof destination !== 'string' || !destination.trim()) {
    throw new GitError('destination is required (an absolute path for the clone).');
  }
  if (!path.isAbsolute(destination)) {
    throw new GitError(`The destination must be an absolute path, for example /home/you/code/repo. Received "${destination}".`);
  }

  const resolved = path.resolve(destination);
  for (const root of forbiddenRoots) {
    if (!root) continue;
    const normalRoot = path.resolve(root);
    if (resolved === normalRoot || resolved.startsWith(`${normalRoot}${path.sep}`)) {
      throw new GitError(`The destination cannot be inside ${normalRoot}. Choose a folder outside the app and state directories.`);
    }
  }

  let existing = null;
  try {
    existing = await fsp.stat(resolved);
  } catch (error) {
    if (error.code !== 'ENOENT') throw new GitError(`The destination cannot be inspected: ${error.code || 'unknown error'}.`);
  }

  if (existing) {
    if (!existing.isDirectory()) {
      throw new GitError(`The destination already exists and is not a directory: ${resolved}`);
    }
    const entries = await fsp.readdir(resolved);
    if (entries.length > 0) {
      throw new GitError(`The destination directory is not empty: ${resolved}. Pass a new folder path.`);
    }
  } else {
    await fsp.mkdir(path.dirname(resolved), { recursive: true });
  }

  return resolved;
}

/**
 * Clones a repository with a stored secret used as the HTTPS password.
 * Username defaults to x-access-token, which GitHub accepts for any token type.
 * There is no push variant: this is read-only access to source code.
 */
export async function gitClone({
  repoUrl,
  destination,
  secretValue,
  username = 'x-access-token',
  branch,
  depth,
  dataDir,
  appRoot,
  baseEnv = process.env,
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  let target;
  try {
    target = validateOutboundUrl(repoUrl);
  } catch (error) {
    throw new GitError(error.message || 'The remote URL is not allowed.', 'GIT_REMOTE_BLOCKED');
  }

  if (typeof secretValue !== 'string' || secretValue.length === 0) {
    throw new GitError('The stored secret is empty.');
  }
  if (/[\r\n\0]/.test(String(username))) {
    throw new GitError('The username cannot contain line breaks or NUL bytes.');
  }
  if (branch !== undefined && branch !== null) {
    if (typeof branch !== 'string' || !branch.trim() || /[\r\n\0]/.test(branch)) {
      throw new GitError('branch must be a non-empty string without line breaks.');
    }
  }
  let cloneDepth = null;
  if (depth !== undefined && depth !== null) {
    const parsed = Number(depth);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 5000) {
      throw new GitError('depth must be a whole number between 1 and 5000.');
    }
    cloneDepth = parsed;
  }

  const allowHttp = isLiteralLoopback(target.hostname);
  // Vet the remote before touching the destination or invoking git.
  try {
    await resolveVettedAddress(target.hostname, { allowLoopback: allowHttp });
  } catch {
    throw new GitError(
      `The remote host is blocked. Use a public https remote, not a private or link-local address (${target.hostname}).`,
      'GIT_REMOTE_BLOCKED',
    );
  }

  const resolved = await prepareDestination(destination, [dataDir, appRoot]);

  const workspace = await fsp.mkdtemp(path.join(os.tmpdir(), 'secrets-git-'));
  const askpassPath = path.join(workspace, 'askpass.sh');

  try {
    await fsp.mkdir(path.join(workspace, 'home'), { recursive: true, mode: 0o700 });
    await fsp.mkdir(path.join(workspace, 'xdg'), { recursive: true, mode: 0o700 });
    await fsp.writeFile(askpassPath, ASKPASS_SOURCE, { mode: 0o700 });
    await fsp.writeFile(path.join(workspace, 'gitconfig'), '', { mode: 0o600 });

    const args = buildGitArgs({
      target,
      username,
      branch,
      depth: cloneDepth,
      destination: resolved,
    });
    const env = buildGitEnv(workspace, baseEnv, { allowHttp });

    const result = await new Promise((resolve, reject) => {
      let settled = false;
      let stdout = '';
      let stderr = '';

      let child;
      try {
        child = spawn('git', args, {
          cwd: path.dirname(resolved),
          env,
          stdio: ['ignore', 'pipe', 'pipe', 'pipe', 'pipe'],
        });
      } catch (error) {
        reject(new GitError(`git could not be started: ${error.code || error.message}. Install git and try again.`));
        return;
      }

      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn(value);
      };

      const timer = setTimeout(() => {
        child.kill('SIGTERM');
        setTimeout(() => child.kill('SIGKILL'), 2000).unref?.();
        finish(reject, new GitError(`git clone did not finish within ${Math.round(timeoutMs / 1000)} seconds.`));
      }, Math.max(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 5000));
      timer.unref?.();

      child.stdout.on('error', () => {});
      child.stderr.on('error', () => {});
      child.stdout.on('data', (chunk) => {
        if (stdout.length < MAX_OUTPUT_CHARS * 2) stdout += chunk.toString();
      });
      child.stderr.on('data', (chunk) => {
        if (stderr.length < MAX_OUTPUT_CHARS * 2) stderr += chunk.toString();
      });

      // Hand the credential over pipes only. `end()` closes them so git sees EOF.
      // git may exit before reading; that raises EPIPE, which must stay local to
      // these streams so the real failure is reported by the close handler.
      for (const [index, value] of [[3, username], [4, secretValue]]) {
        const pipe = child.stdio[index];
        if (!pipe) continue;
        pipe.on('error', () => {});
        try {
          pipe.end(`${value}\n`);
        } catch {
          // The close handler below reports whatever git actually said.
        }
      }

      child.on('error', (error) => {
        if (error.code === 'ENOENT') {
          finish(reject, new GitError('git is not installed. Install git and try again.'));
          return;
        }
        finish(reject, new GitError(`git could not run: ${error.code || error.message}.`));
      });

      child.on('close', (code) => {
        const output = redact(`${stderr}${stdout}`.trim(), secretValue);
        if (code === 0) {
          finish(resolve, {
            ok: true,
            destination: resolved,
            branch: branch || null,
            url: target.toString(),
            output: tail(output),
          });
          return;
        }
        const reason = friendlyFailure(output);
        finish(reject, new GitError(`${reason}${output ? `\n\n${tail(output)}` : ''}`));
      });
    });

    return result;
  } finally {
    await fsp.rm(workspace, { recursive: true, force: true }).catch(() => {});
  }
}
