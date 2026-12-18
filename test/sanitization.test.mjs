import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';

import { HARNESS_IDS } from '../src/connect.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const SELF = path.basename(import.meta.filename);

// Build the patterns from fragments so this file does not match itself.
const FORBIDDEN = [
  ['/home/', 'william', 'delday', 'marketing'].join(''),
  ['william', 'delday', 'marketing'].join(''),
  ['Byte', 'Buster'].join(''),
  ['byte', '_buster'].join(''),
  ['Suite', '-Web'].join(''),
  ['/home/', 'YOUR_USER'].join(''),
  ['@', 'gmail', '.com'].join(''),
];

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.mjs',
  '.js',
  '.json',
  '.jsonc',
  '.toml',
  '.yml',
  '.yaml',
  '.sh',
  '.txt',
  '.css',
  '.html',
  '.svg',
]);

const SKIP_DIRS = new Set(['.git', 'node_modules', '.opencode', '.gemini', '.agent', '.agents', 'coverage', '.gitnexus']);

const PNG_ASSET_PATH = ['^(', String.raw`(?:\.)?`, '(?:', 'docs/', ')?assets/', ')'].join('');

async function collectFiles(dir, files = []) {
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await collectFiles(path.join(dir, entry.name), files);
      continue;
    }
    if (!entry.isFile()) continue;
    if (entry.name === SELF) continue;
    if (!TEXT_EXTENSIONS.has(path.extname(entry.name))) continue;
    files.push(path.join(dir, entry.name));
  }
  return files;
}

test('repository files contain no personal paths, names, or legacy brand examples', async () => {
  const files = await collectFiles(ROOT);
  assert.ok(files.length > 20, 'expected to scan the repository tree');
  const violations = [];
  for (const file of files) {
    const text = await fs.readFile(file, 'utf8');
    for (const needle of FORBIDDEN) {
      if (text.includes(needle)) {
        violations.push(`${path.relative(ROOT, file)}: contains ${needle}`);
      }
    }
    if (/\/home\/(?!you\/)[A-Za-z0-9_.-]+/.test(text)) {
      violations.push(`${path.relative(ROOT, file)}: contains non-placeholder /home/ path`);
    }
    if (/sva_(?!0{16}_)[0-9a-f]{16}_[A-Za-z0-9_-]{30,}/.test(text)) {
      violations.push(`${path.relative(ROOT, file)}: contains real-looking sva_ token`);
    }
    if (text.includes(['wdeldaybytebuster', '/secrets-manager'].join(''))) {
      violations.push(`${path.relative(ROOT, file)}: contains stale secrets-manager GitHub URL`);
    }
  }
  assert.deepEqual(violations, []);
});

test('.gitignore excludes vault state and local runtime artifacts', async () => {
  const text = await fs.readFile(path.join(ROOT, '.gitignore'), 'utf8');
  for (const entry of [
    'vault.json',
    '*.v1-backup-*',
    '*.pre-restore',
    '*.bak-*',
    'usage.json',
    'daemon.json',
    'daemon.lock',
    '*.log',
    '*.log.*',
    '.env*',
    'node_modules/',
    '.opencode/',
    '.gemini/',
    '.agent/',
    '.agents/',
    '.gitnexus/',
    '.mcp.json',
    '.cursor/',
    '.codex/',
    '.qwen/',
    '.zed/',
    'opencode.json',
  ]) {
    assert.ok(text.includes(entry), `.gitignore must include ${entry}`);
  }
});

test('package metadata is publishable, dependency-free, and points at the repository', async () => {
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.version, '3.1.0');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.engines.node, '>=24.0.0');
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.bin.BaseVault, './bin/secrets.mjs');
  assert.equal(pkg.bin.Secrets, './bin/secrets.mjs');
  assert.equal(pkg.repository.url, 'git+https://github.com/wdeldaybytebuster/neurosync-basevault.git');
  assert.equal(pkg.homepage, 'https://github.com/wdeldaybytebuster/neurosync-basevault#readme');
  assert.equal(pkg.bugs.url, 'https://github.com/wdeldaybytebuster/neurosync-basevault/issues');
});

test('root MCP manifests use portable commands and a placeholder token', async () => {
  const mcp = JSON.parse(await fs.readFile(path.join(ROOT, 'mcp.json'), 'utf8'));
  assert.equal(mcp.mcpServers.secrets.command, 'Secrets');
  assert.deepEqual(mcp.mcpServers.secrets.args, ['mcp']);
  assert.match(mcp.mcpServers.secrets.env.SECRETS_AGENT_TOKEN, /PASTE/);

  const server = JSON.parse(await fs.readFile(path.join(ROOT, 'server.json'), 'utf8'));
  assert.equal(server.name, 'io.github.wdeldaybytebuster/neurosync-basevault');
  assert.equal(server.title, 'NeuroSync BaseVault');
  assert.equal(server.version, '3.1.0');
  assert.equal(server.repository.url, 'https://github.com/wdeldaybytebuster/neurosync-basevault');
  assert.equal(server.packages, undefined);
});

test('the portable skill and built-in MCP guide document every tool, the no-plaintext rule, and the consumer non-modification boundary', async () => {
  const skill = await fs.readFile(
    path.join(ROOT, 'skills', 'secrets-vault', 'SKILL.md'),
    'utf8',
  );
  const guideSource = await fs.readFile(path.join(ROOT, 'src', 'mcp-guide.mjs'), 'utf8');
  for (const [label, text] of [
    ['skills/secrets-vault/SKILL.md', skill],
    ['src/mcp-guide.mjs', guideSource],
  ]) {
    for (const tool of [
      'vault_status',
      'list_secrets',
      'use_secret_http',
      'git_clone',
      'lock_vault',
    ]) {
      assert.ok(text.includes(tool), `${label} must mention ${tool}`);
    }
    assert.ok(text.includes('basevault://guide/how-it-works'), `${label} must reference guide URI`);
    assert.match(text, /never ask the human to paste a secret/i, label);
    assert.match(text, /immutable local security boundary/i, label);
    assert.match(text, /~\/\.local\/share\/secrets-manager/, label);
    assert.match(text, /~\/\.local\/state\/secrets-manager/, label);
    assert.match(text, /MIT license/i, label);
    assert.doesNotMatch(text, /sva_[A-Za-z0-9_-]{20,}/, label);
  }
  assert.ok(guideSource.includes('scaffold_secret'), 'src/mcp-guide.mjs must mention scaffold_secret');
});

test('README, HARNESS-SETUP, and HARNESS_CONFIGS document every supported harness and alias', async () => {
  assert.equal(HARNESS_IDS.length, 13);
  const docs = [
    'README.md',
    path.join('docs', 'HARNESS-SETUP.md'),
    path.join('skills', 'secrets-vault', 'references', 'HARNESS_CONFIGS.md'),
  ];
  for (const relPath of docs) {
    const text = await fs.readFile(path.join(ROOT, relPath), 'utf8');
    for (const id of [...HARNESS_IDS, 'agy', 'copilot']) {
      assert.match(text, new RegExp(`\\b${id}\\b`, 'i'), `${relPath} must document ${id}`);
    }
  }
});

test('user docs cover the v3.1 helpers and every connect target', async () => {
  for (const relPath of [
    'README.md',
    path.join('docs', 'QUICKSTART.md'),
    path.join('docs', 'USER-MANUAL.md'),
  ]) {
    const text = await fs.readFile(path.join(ROOT, relPath), 'utf8');
    for (const needle of ['stop', 'doctor', 'audit', '--no-browser']) {
      assert.ok(text.includes(needle), `${relPath} must mention ${needle}`);
    }
  }

  const harnessSetup = await fs.readFile(path.join(ROOT, 'docs', 'HARNESS-SETUP.md'), 'utf8');
  for (const id of HARNESS_IDS) {
    if (id === 'generic') continue;
    assert.match(
      harnessSetup,
      new RegExp(`Secrets connect ${id}\\b`),
      `HARNESS-SETUP must show Secrets connect ${id}`,
    );
  }

  const configs = await fs.readFile(
    path.join(ROOT, 'skills', 'secrets-vault', 'references', 'HARNESS_CONFIGS.md'),
    'utf8',
  );
  for (const id of ['freebuff', 'qwen', 'vscode', 'zed']) {
    assert.match(configs, new RegExp(`Secrets connect ${id}\\b`));
  }
  assert.match(configs, /--print --format yaml/);
});

test('marketplace manifests, install guide, funding, and SVG assets are portable', async () => {
  const readJson = async (relPath) =>
    JSON.parse(await fs.readFile(path.join(ROOT, relPath), 'utf8'));

  const glama = await readJson('glama.json');
  assert.equal(glama.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glama.maintainers, ['wdeldaybytebuster']);

  const gemini = await readJson('gemini-extension.json');
  assert.equal(gemini.name, 'neurosync-basevault');
  assert.equal(gemini.version, '3.1.0');
  assert.ok(gemini.description.length > 20);
  assert.deepEqual(gemini.mcpServers.secrets, {
    command: 'node',
    args: ['${extensionPath}${/}src${/}mcp.mjs'],
    env: { SECRETS_AGENT_TOKEN: '${SECRETS_AGENT_TOKEN}' },
  });
  assert.deepEqual(gemini.settings, [
    {
      name: 'BaseVault Agent Token',
      description: 'Scoped sva_... agent token issued in the NeuroSync BaseVault UI',
      envVar: 'SECRETS_AGENT_TOKEN',
      sensitive: true,
    },
  ]);

  const cursor = await readJson(path.join('.cursor-plugin', 'plugin.json'));
  assert.equal(cursor.name, 'neurosync-basevault');
  assert.equal(cursor.version, '3.1.0');
  assert.ok(cursor.description.length > 20);
  assert.equal(cursor.license, 'MIT');
  assert.equal(cursor.author, 'William James Delday');
  assert.equal(cursor.repository, 'https://github.com/wdeldaybytebuster/neurosync-basevault');
  assert.equal(cursor.mcpServers, './mcp.json');
  assert.equal(cursor.skills, './skills');

  const install = await fs.readFile(path.join(ROOT, 'llms-install.md'), 'utf8');
  for (const needle of [
    'git clone https://github.com/wdeldaybytebuster/neurosync-basevault.git',
    './install.sh',
    'BaseVault --no-browser',
    'BaseVault connect <harness>',
    'hidden prompt',
    'BaseVault doctor',
    'Never ask the human to paste a secret',
  ]) {
    assert.ok(install.includes(needle), `llms-install.md must include ${needle}`);
  }

  const funding = await fs.readFile(path.join(ROOT, '.github', 'FUNDING.yml'), 'utf8');
  assert.match(funding, /^github: \[wdeldaybytebuster\]$/m);
  for (const platform of [
    'ko_fi',
    'buy_me_a_coffee',
    'polar',
    'open_collective',
    'liberapay',
    'custom',
  ]) {
    assert.match(
      funding,
      new RegExp(`^# ${platform}:`, 'm'),
      `FUNDING.yml must keep a commented ${platform} line`,
    );
  }

  const beta = await fs.readFile(
    path.join(ROOT, '.github', 'ISSUE_TEMPLATE', 'beta_feedback.yml'),
    'utf8',
  );
  for (const id of ['os', 'node', 'harness', 'doctor']) {
    assert.match(beta, new RegExp(`id: ${id}\\b`), `beta_feedback.yml must ask for ${id}`);
  }
  assert.match(beta, /Never paste secrets or tokens/i);

  const triage = await fs.readFile(
    path.join(ROOT, '.github', 'workflows', 'community-triage.yml'),
    'utf8',
  );
  assert.match(triage, /github\.actor != 'wdeldaybytebuster'/);
  assert.match(triage, /needs-triage/);
  assert.match(triage, /beta-feedback/);
  assert.match(triage, /ALERT_WEBHOOK_URL/);
  // Fork PRs must be labelled with a base-repo token, never by running their code.
  assert.match(triage, /pull_request_target:/);
  assert.doesNotMatch(triage, /^\s{2}pull_request:/m);
  assert.doesNotMatch(triage, /actions\/checkout/);
  assert.doesNotMatch(triage, /\$\{\{\s*github\.event/i);
  for (const permission of [
    'contents: read',
    'issues: write',
    'pull-requests: write',
    'discussions: write',
  ]) {
    assert.ok(triage.includes(permission), `triage workflow must declare ${permission}`);
  }

  const svgs = [
    ['basevault-icon.svg', '0 0 400 400'],
    ['social-preview.svg', '0 0 1280 640'],
  ];
  for (const [name, viewBox] of svgs) {
    const svg = await fs.readFile(path.join(ROOT, 'docs', 'assets', name), 'utf8');
    assert.match(svg, new RegExp(`^<svg [^>]*viewBox="${viewBox}"`), name);
    assert.match(svg, /<\/svg>\s*$/, name);
    for (const color of ['#08090C', '#D4AF37', '#10B981']) {
      assert.ok(svg.includes(color), `${name} must use ${color}`);
    }
    assert.doesNotMatch(svg, /<filter|<script|onload=|<image|xlink:href|href="http/i, name);
    if (name === 'social-preview.svg') {
      assert.ok(svg.includes('v3.1 PUBLIC BETA · MIT · ZERO DEPS'));
    }
  }

  // Brand PNGs are the GitHub-ready exports of the two SVGs above.
  const PNGS = [
    '01-first-run-setup.png',
    '02-cockpit-dark.png',
    '03-cockpit-light.png',
    '04-new-secret-origins.png',
    '05-agent-token-connect.png',
    '06-step-up-reveal.png',
    '07-mobile-drawer.png',
    'basevault-icon-400.png',
    'social-preview.png',
  ];
  for (const [name, width, height] of [
    ['basevault-icon-400.png', 400, 400],
    ['social-preview.png', 1280, 640],
    ['01-first-run-setup.png', 2880, 1800],
    ['02-cockpit-dark.png', 2880, 1800],
    ['03-cockpit-light.png', 2880, 1800],
    ['04-new-secret-origins.png', 2880, 1800],
    ['05-agent-token-connect.png', 2880, 1800],
    ['06-step-up-reveal.png', 2880, 1800],
    ['07-mobile-drawer.png', 780, 1688],
  ]) {
    const png = await fs.readFile(path.join(ROOT, 'docs', 'assets', name));
    assert.deepEqual(
      [...png.subarray(0, 8)],
      [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
      `${name} must start with the PNG signature`,
    );
    assert.equal(png.subarray(12, 16).toString('latin1'), 'IHDR', `${name} must start with IHDR`);
    assert.equal(png.readUInt32BE(16), width, `${name} width`);
    assert.equal(png.readUInt32BE(20), height, `${name} height`);
  }

  const readme = await fs.readFile(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /docs\/assets\/basevault-icon\.svg/);
  for (const target of ['SPONSORS.md', 'ROADMAP.md', 'CHANGELOG.md', 'llms-install.md', 'beta_feedback.yml']) {
    assert.ok(readme.includes(target), `README must link to ${target}`);
  }

  // Every relative image path in the customer docs must resolve to a real file.
  const assetDocs = [
    'README.md',
    path.join('docs', 'QUICKSTART.md'),
    path.join('docs', 'USER-MANUAL.md'),
    path.join('docs', 'HARNESS-SETUP.md'),
  ];
  for (const relPath of assetDocs) {
    const text = await fs.readFile(path.join(ROOT, relPath), 'utf8');
    for (const ref of text.matchAll(/(?:src|srcset)="([^"]+)"|!\[[^\]]*\]\(([^\)]+)\)/g)) {
      const target = (ref[1] ?? ref[2]).split(/\s+/)[0].split('#')[0];
      if (!new RegExp(PNG_ASSET_PATH).test(target)) continue;
      const abs = path.resolve(path.dirname(path.join(ROOT, relPath)), target);
      const stat = await fs.stat(abs).catch(() => null);
      assert.ok(stat?.isFile(), `${relPath} references missing image ${target}`);
    }
  }
});
