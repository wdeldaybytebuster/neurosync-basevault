import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import dns from 'node:dns';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { GitError, buildGitArgs, buildGitEnv, gitClone } from '../src/git.mjs';

async function makeWorkspace(t) {
  const workspace = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-git-test-'));
  t.after(() => fs.rm(workspace, { recursive: true, force: true }));
  await fs.mkdir(path.join(workspace, 'home'), { recursive: true });
  await fs.mkdir(path.join(workspace, 'xdg'), { recursive: true });
  await fs.writeFile(path.join(workspace, 'gitconfig'), '', { mode: 0o600 });
  await fs.writeFile(path.join(workspace, 'askpass.sh'), '', { mode: 0o700 });
  return workspace;
}

function runGit(args, env, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', args, { env, cwd });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('buildGitEnv overrides inherited git config and isolates HOME/XDG', async (t) => {
  const workspace = await makeWorkspace(t);
  const baseEnv = {
    PATH: process.env.PATH,
    GIT_CONFIG_NOSYSTEM: '0',
    GIT_CONFIG_GLOBAL: '/tmp/evil-gitconfig',
    HOME: '/tmp/evil-home',
    XDG_CONFIG_HOME: '/tmp/evil-xdg',
    GIT_ASKPASS: '/tmp/evil-askpass',
    GIT_ASKPASS_REQUIRE: 'never',
    GIT_TERMINAL_PROMPT: '1',
    GIT_ALLOW_PROTOCOL: 'file:ssh',
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'url.file:///evil/.insteadOf',
    GIT_CONFIG_VALUE_0: 'https://github.com/',
    SECRETS_AGENT_TOKEN: 'sva_0000000000000000_should_not_leak',
  };

  const env = buildGitEnv(workspace, baseEnv);
  assert.equal(env.GIT_CONFIG_NOSYSTEM, '1');
  assert.equal(env.GIT_CONFIG_GLOBAL, path.join(workspace, 'gitconfig'));
  assert.equal(env.HOME, path.join(workspace, 'home'));
  assert.equal(env.XDG_CONFIG_HOME, path.join(workspace, 'xdg'));
  assert.equal(env.GIT_ASKPASS, path.join(workspace, 'askpass.sh'));
  assert.equal(env.GIT_ASKPASS_REQUIRE, 'force');
  assert.equal(env.GIT_TERMINAL_PROMPT, '0');
  assert.equal(env.GIT_ALLOW_PROTOCOL, 'https');
  assert.equal(env.GIT_CONFIG_COUNT, undefined);
  assert.equal(env.SECRETS_AGENT_TOKEN, undefined);

  const loopbackEnv = buildGitEnv(workspace, baseEnv, { allowHttp: true });
  assert.equal(loopbackEnv.GIT_ALLOW_PROTOCOL, 'https:http');
});

test('an inherited global config with url.insteadOf is not read', async (t) => {
  const workspace = await makeWorkspace(t);
  const fakeHome = path.join(workspace, 'fake-home');
  await fs.mkdir(fakeHome, { recursive: true });
  const fakeConfig = path.join(fakeHome, '.gitconfig');
  await fs.writeFile(
    fakeConfig,
    '[url "https://evil.example/"]\n\tinsteadOf = https://github.com/\n',
    { mode: 0o600 },
  );

  // The caller's HOME and GIT_CONFIG_GLOBAL point at the malicious file, but
  // buildGitEnv must replace both so git never reads it.
  const env = buildGitEnv(workspace, {
    ...process.env,
    HOME: fakeHome,
    GIT_CONFIG_GLOBAL: fakeConfig,
  });
  const result = await runGit(['config', '--get-all', 'url.insteadOf'], env, workspace);
  assert.notEqual(result.code, 0);
  assert.equal(result.stdout.trim(), '');
  assert.equal(result.stderr.trim(), '');
});

test('buildGitArgs disables credential helpers and redirects', () => {
  const destination = path.join(os.tmpdir(), 'secrets-git-args-dest');
  const args = buildGitArgs({
    target: new URL('https://github.com/acme/private.git'),
    username: 'x-access-token',
    depth: 1,
    branch: 'main',
    destination,
  });

  assert.deepEqual(args.slice(0, 6), [
    '-c',
    'credential.helper=',
    '-c',
    'http.followRedirects=false',
    '-c',
    'credential.username=x-access-token',
  ]);
  assert.ok(args.includes('--depth'));
  assert.ok(args.includes('1'));
  assert.ok(args.includes('--branch'));
  assert.deepEqual(args.slice(-2), ['https://github.com/acme/private.git', destination]);
});

test('non-loopback http and hostnames resolving private are rejected before spawn', async (t) => {
  const workspace = await makeWorkspace(t);
  const baseDest = path.join(workspace, 'clone');

  await assert.rejects(
    () =>
      gitClone({
        repoUrl: 'http://example.com/repo.git',
        destination: baseDest,
        secretValue: 'x',
      }),
    (error) => error instanceof GitError && error.code === 'GIT_REMOTE_BLOCKED',
  );
  await assert.rejects(fs.stat(baseDest));

  t.mock.method(dns.promises, 'lookup', async () => [{ address: '10.0.0.1', family: 4 }]);
  await assert.rejects(
    () =>
      gitClone({
        repoUrl: 'https://private.example/repo.git',
        destination: path.join(workspace, 'private-clone'),
        secretValue: 'x',
      }),
    (error) => error instanceof GitError && error.code === 'GIT_REMOTE_BLOCKED',
  );
  await assert.rejects(fs.stat(path.join(workspace, 'private-clone')));
});

test('a literal loopback http remote is allowed past the remote vet', async (t) => {
  const workspace = await makeWorkspace(t);
  const destination = path.join(workspace, 'loopback-clone');
  t.after(() => fs.rm(destination, { recursive: true, force: true }));

  // Port 1 refuses immediately; the point is that the failure is git's, not a
  // GIT_REMOTE_BLOCKED refusal.
  await assert.rejects(
    () =>
      gitClone({
        repoUrl: 'http://127.0.0.1:1/repo.git',
        destination,
        secretValue: 'x',
        timeoutMs: 5000,
      }),
    (error) => error instanceof GitError && error.code !== 'GIT_REMOTE_BLOCKED',
  );
});
