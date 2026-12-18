import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';

import { HARNESS_IDS, parseConnectArgs } from '../src/connect.mjs';
import {
  CONNECT_HARNESSES,
  DENSITY_STORAGE_KEY,
  GENERIC_FORMATS,
  PANE_STORAGE_KEY,
  agentStatus,
  agentStatusLabel,
  buildDeleteProjectMessage,
  connectCommand,
  connectHarnessLabel,
  countScopeFilterBuckets,
  countdownLabel,
  countdownRemainingMs,
  defaultProjectForDialog,
  filterSecrets,
  filterSecretsByQueue,
  formatAuditEvent,
  formatCountdown,
  formatLastUsed,
  formatUsedLabel,
  isCountdownExpired,
  isPendingSecret,
  isSessionLoss,
  maskSecretPreview,
  normalizeQueueFilter,
  normalizeShellTab,
  parseDensityMode,
  parsePaneState,
  resolveConnectHarnessId,
  selectUnlockCopy,
  selfSetupPrompt,
  serializePaneState,
  shellQuote,
  shouldHandlePaneShortcut,
  summarizePendingSecrets,
  tokenIdPrefix,
} from '../public/lib.js';

test('creating a secret defaults to the scope currently being viewed', () => {
  assert.equal(defaultProjectForDialog('create', null, 'project-1'), 'project-1');
  assert.equal(defaultProjectForDialog('create', null, 'global'), null);
  assert.equal(defaultProjectForDialog('create', null, undefined), null);
  assert.equal(defaultProjectForDialog('create', null, null), null);
});

test('editing a Global secret while viewing a project keeps it Global', () => {
  // Regression for Bug 1.1: saving must not silently move the secret into the
  // project the user happens to be looking at.
  assert.equal(defaultProjectForDialog('edit', null, 'project-1'), null);
  assert.equal(defaultProjectForDialog('edit', undefined, 'project-1'), null);
});

test('editing a project secret keeps its own project regardless of the view', () => {
  assert.equal(defaultProjectForDialog('edit', 'project-2', 'project-1'), 'project-2');
  assert.equal(defaultProjectForDialog('edit', 'project-2', 'global'), 'project-2');
});

test('reveal countdown rounds up, clamps at zero, and formats m:ss', () => {
  const now = Date.parse('2026-12-13T12:00:00.000Z');
  assert.equal(countdownRemainingMs(now + 40000, now), 40000);
  assert.equal(formatCountdown(40000), '0:40');
  assert.equal(formatCountdown(61000), '1:01');
  assert.equal(formatCountdown(59999), '1:00');
  assert.equal(formatCountdown(1), '0:01');
  assert.equal(formatCountdown(0), '0:00');
  assert.equal(formatCountdown(-5000), '0:00');
  assert.equal(countdownLabel(new Date(now + 9000).toISOString(), now), '0:09');
});

test('countdown expiry is detected for past and invalid deadlines', () => {
  const now = 1000000;
  assert.equal(isCountdownExpired(now - 1, now), true);
  assert.equal(isCountdownExpired(now, now), true);
  assert.equal(isCountdownExpired(now + 1, now), false);
  assert.equal(isCountdownExpired('not-a-date', now), true);
  assert.equal(countdownRemainingMs('not-a-date', now), 0);
});

test('secret filtering is case-insensitive, trims, and leaves the input untouched', () => {
  const secrets = [
    { id: '1', name: 'Stripe_Key' },
    { id: '2', name: 'OPENAI_TOKEN' },
    { id: '3', name: 'cloudflare' },
  ];
  assert.deepEqual(filterSecrets(secrets, 'stripe').map((s) => s.id), ['1']);
  assert.deepEqual(filterSecrets(secrets, '  KEY  ').map((s) => s.id), ['1']);
  assert.deepEqual(filterSecrets(secrets, 'TOKEN').map((s) => s.id), ['2']);
  assert.deepEqual(filterSecrets(secrets, 'cloud').map((s) => s.id), ['3']);
  assert.equal(filterSecrets(secrets, 'nomatch').length, 0);
  assert.deepEqual(filterSecrets(secrets, '').map((s) => s.id), ['1', '2', '3']);
  assert.equal(filterSecrets(secrets, '').length, 3);
  assert.equal(secrets.length, 3);
  assert.notEqual(filterSecrets(secrets, ''), secrets);
});

test('agent status and token prefix helpers expose no full token', () => {
  assert.equal(agentStatus({ revokedAt: null }), 'active');
  assert.equal(agentStatus({ revokedAt: '2026-01-01T00:00:00.000Z' }), 'revoked');
  assert.equal(agentStatus(undefined), 'active');
  assert.equal(agentStatusLabel({ revokedAt: null }), 'Active');
  assert.equal(agentStatusLabel({ revokedAt: '2026-01-01T00:00:00.000Z' }), 'Revoked');
  assert.equal(tokenIdPrefix('0123456789abcdef'), '01234567');
  assert.equal(tokenIdPrefix('short'), 'short');
  assert.equal(tokenIdPrefix(null), '');
});

test('last-used labels are relative and deterministic', () => {
  const now = Date.parse('2026-12-13T12:00:00.000Z');
  assert.equal(formatLastUsed(null, now), 'Never used');
  assert.equal(formatLastUsed('not-a-date', now), 'Never used');
  assert.equal(formatLastUsed(new Date(now - 5000).toISOString(), now), 'Just now');
  assert.equal(formatLastUsed(new Date(now - 5 * 60000).toISOString(), now), '5m ago');
  assert.equal(formatLastUsed(new Date(now - 3 * 3600000).toISOString(), now), '3h ago');
  assert.equal(formatLastUsed(new Date(now - 2 * 86400000).toISOString(), now), '2d ago');
});

test('used labels never read "Used Never used"', () => {
  const now = Date.parse('2026-12-13T12:00:00.000Z');
  assert.equal(formatUsedLabel(null, now), 'Never used');
  assert.equal(formatUsedLabel('not-a-date', now), 'Never used');
  assert.equal(formatUsedLabel(undefined, now), 'Never used');
  assert.equal(formatUsedLabel(new Date(now - 5 * 60000).toISOString(), now), 'Used 5m ago');
});

test('only expired UI session or step-up 401s count as session loss', () => {
  assert.equal(isSessionLoss({ status: 401, code: 'STEP_UP_REQUIRED' }), true);
  assert.equal(isSessionLoss({ status: 401, code: 'SESSION_REQUIRED' }), true);
  // Credential and validation errors belong in the dialog that raised them.
  assert.equal(isSessionLoss({ status: 401, code: 'BAD_CREDENTIAL' }), false);
  assert.equal(isSessionLoss({ status: 401, code: 'LOCKED' }), false);
  assert.equal(isSessionLoss({ status: 400 }), false);
  assert.equal(isSessionLoss({ status: 403, code: 'STEP_UP_REQUIRED' }), false);
  assert.equal(isSessionLoss(null), false);
});

test('connect helpers cover every supported harness', () => {
  const ids = CONNECT_HARNESSES.map((item) => item.id);
  assert.deepEqual(ids, HARNESS_IDS);
  assert.deepEqual(CONNECT_HARNESSES, [
    { id: 'opencode', label: 'OpenCode' },
    { id: 'claude', label: 'Claude Code' },
    { id: 'cursor', label: 'Cursor' },
    { id: 'antigravity', label: 'Antigravity (agy)' },
    { id: 'windsurf', label: 'Windsurf' },
    { id: 'cline', label: 'Cline' },
    { id: 'roo', label: 'Roo Code' },
    { id: 'codex', label: 'Codex CLI' },
    { id: 'freebuff', label: 'Freebuff' },
    { id: 'qwen', label: 'Qwen Code' },
    { id: 'vscode', label: 'VS Code / GitHub Copilot (copilot)' },
    { id: 'zed', label: 'Zed' },
    { id: 'generic', label: 'Generic / Other Harness' },
  ]);
  assert.equal(ids.length, 13);
  for (const id of ids) assert.ok(connectHarnessLabel(id).length > 0);
  assert.equal(resolveConnectHarnessId('agy'), 'antigravity');
  assert.equal(connectHarnessLabel('agy'), 'Antigravity (agy)');
  assert.equal(resolveConnectHarnessId('copilot'), 'vscode');
  assert.equal(connectHarnessLabel('copilot'), 'VS Code / GitHub Copilot (copilot)');
});

test('every UI harness option produces a hidden-prompt default command, opt-in --token command, and a token-free prompt', () => {
  const sampleToken = 'sva_test_token';
  for (const { id } of CONNECT_HARNESSES) {
    if (id === 'generic') {
      for (const format of GENERIC_FORMATS) {
        const defaultCmd = connectCommand(id, sampleToken, { format });
        assert.equal(defaultCmd, `Secrets connect generic --print --format ${format}`);
        assert.doesNotMatch(defaultCmd, /sva_/);

        const cmd = connectCommand(id, sampleToken, { format, includeToken: true });
        assert.equal(
          cmd,
          `Secrets connect generic --print --format ${format} --with-token --token ${sampleToken}`,
        );
        const tokens = cmd.split(' ').slice(2);
        const parsed = parseConnectArgs(tokens);
        assert.equal(parsed.harness, 'generic');
        assert.equal(parsed.print, true);
        assert.equal(parsed.withToken, true);
        assert.equal(parsed.format, format);
        assert.equal(parsed.token, sampleToken);

        const prompt = selfSetupPrompt(id, { format });
        assert.doesNotMatch(prompt, /sva_/);
        assert.match(prompt, /Agent token \(input hidden\):/);
        assert.match(prompt, /Secrets connect generic --path <mcp-config-file>/);
        assert.match(prompt, new RegExp(`Secrets connect generic --print --format ${format}`));
      }
      continue;
    }

    const defaultCmd = connectCommand(id, sampleToken);
    assert.equal(defaultCmd, `Secrets connect ${id}`);
    assert.doesNotMatch(defaultCmd, /sva_/);

    const cmd = connectCommand(id, sampleToken, { includeToken: true });
    assert.equal(cmd, `Secrets connect ${id} --token ${sampleToken}`);
    const parsed = parseConnectArgs(cmd.split(' ').slice(2));
    assert.equal(parsed.harness, id);
    assert.equal(parsed.token, sampleToken);

    const prompt = selfSetupPrompt(id);
    assert.doesNotMatch(prompt, /sva_/);
    assert.match(prompt, new RegExp(`Secrets connect ${id}`));
    assert.match(prompt, /Agent token \(input hidden\):/);
  }

  const agyDefault = connectCommand('agy', sampleToken);
  assert.equal(agyDefault, 'Secrets connect antigravity');
  const agyCmd = connectCommand('agy', sampleToken, { includeToken: true });
  assert.equal(agyCmd, `Secrets connect antigravity --token ${sampleToken}`);
  const agyPrompt = selfSetupPrompt('agy');
  assert.doesNotMatch(agyPrompt, /sva_/);
  assert.match(agyPrompt, /Secrets connect agy/);
});

test('public/index.html wires the harness, format, opt-in token toggle, command, and prompt controls', async () => {
  const html = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'index.html'), 'utf8');
  for (const id of [
    'agent-token-harness',
    'agent-token-format-field',
    'agent-token-format',
    'agent-token-include-flag',
    'agent-token-command',
    'agent-token-prompt',
  ]) {
    assert.ok(html.includes(`id="${id}"`), `index.html must include #${id}`);
  }
});

test('connectCommand defaults to hidden prompt and quotes shell-unsafe tokens when opted in', () => {
  assert.equal(connectCommand('opencode', 'sva_abc123'), 'Secrets connect opencode');
  assert.equal(
    connectCommand('opencode', 'sva_abc123', { includeToken: true }),
    'Secrets connect opencode --token sva_abc123',
  );
  assert.equal(
    connectCommand('codex', "sva_ab'cd", { includeToken: true }),
    "Secrets connect codex --token 'sva_ab'\\''cd'",
  );
  assert.equal(connectCommand('cursor', '', { includeToken: true }), 'Secrets connect cursor');
  assert.equal(shellQuote('plain-token_1'), 'plain-token_1');
  assert.equal(shellQuote('a b'), "'a b'");
});

test('unknown harnesses fall back to the first entry instead of injecting markup', () => {
  assert.equal(connectCommand('<img src=x>', 'sva_x'), 'Secrets connect opencode');
  assert.equal(
    connectCommand('<img src=x>', 'sva_x', { includeToken: true }),
    'Secrets connect opencode --token sva_x',
  );
  assert.match(selfSetupPrompt('<script>'), /OpenCode/);
  assert.match(selfSetupPrompt('openai;&rm -rf'), /OpenCode/);
});

test('the self-setup prompt never contains a token', () => {
  const prompt = selfSetupPrompt('claude');
  assert.match(prompt, /Secrets connect claude/);
  assert.match(prompt, /Agent token \(input hidden\)/);
  assert.match(prompt, /never print the token/i);
  assert.doesNotMatch(prompt, /sva_/);
});

test('the terminal command carries the real token only when opted in', () => {
  assert.equal(connectCommand('claude', 'sva_live_example'), 'Secrets connect claude');
  const command = connectCommand('claude', 'sva_live_example', { includeToken: true });
  assert.match(command, /--token sva_live_example$/);
});

test('maskSecretPreview masks characters while preserving line breaks', () => {
  assert.equal(maskSecretPreview('abc\ndef\r\n12'), '•••\n•••\r\n••');
  assert.equal(maskSecretPreview(''), '');
  assert.equal(maskSecretPreview(null), '');
});

test('cross-browser secret masking, keycode password toggles, and cross-tab lock are wired', async () => {
  const html = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'index.html'), 'utf8');
  const css = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'styles.css'), 'utf8');
  const app = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'app.js'), 'utf8');

  assert.doesNotMatch(css, /-webkit-text-security/i);
  assert.match(css, /\.secret-mask-mirror/);
  assert.ok(html.includes('id="secret-value-mirror"'));
  for (const id of ['unlock-keycode', 'step-up-keycode', 'rotate-current-keycode']) {
    assert.match(html, new RegExp(`id="${id}"[^>]*type="password"`));
    assert.ok(html.includes(`data-toggle-password="${id}"`), `missing toggle for ${id}`);
  }
  assert.match(app, /notifyVaultLocked/);
  assert.match(app, /type:\s*'locked'/);
  assert.match(app, /clearClipboardOnLockBestEffort/);
});

test('pane state persistence helpers validate and default cleanly', () => {
  assert.equal(PANE_STORAGE_KEY, 'neurosync.basevault.panes');
  assert.deepEqual(parsePaneState(null), { leftCollapsed: false, rightCollapsed: false });
  assert.deepEqual(parsePaneState('{bad json'), { leftCollapsed: false, rightCollapsed: false });
  assert.deepEqual(parsePaneState('[]'), { leftCollapsed: false, rightCollapsed: false });
  assert.deepEqual(parsePaneState(serializePaneState({ leftCollapsed: true, rightCollapsed: false })), {
    leftCollapsed: true,
    rightCollapsed: false,
  });
  assert.deepEqual(parsePaneState('{"leftCollapsed":1,"rightCollapsed":0}'), {
    leftCollapsed: true,
    rightCollapsed: false,
  });
});

test('pane keyboard shortcuts trigger only for bare [ and ] on the vault screen', () => {
  assert.equal(shouldHandlePaneShortcut({ key: '[', currentScreen: 'vault-screen' }), 'left');
  assert.equal(shouldHandlePaneShortcut({ key: ']', currentScreen: 'vault-screen' }), 'right');
  assert.equal(shouldHandlePaneShortcut({ key: 'x', currentScreen: 'vault-screen' }), null);
  assert.equal(shouldHandlePaneShortcut({ key: '[', currentScreen: 'unlock-screen' }), null);
  assert.equal(
    shouldHandlePaneShortcut({ key: '[', currentScreen: 'vault-screen', dialogOpen: true }),
    null,
  );
  for (const tag of ['INPUT', 'TEXTAREA', 'SELECT', 'input']) {
    assert.equal(
      shouldHandlePaneShortcut({ key: ']', currentScreen: 'vault-screen', targetTagName: tag }),
      null,
    );
  }
  assert.equal(
    shouldHandlePaneShortcut({ key: '[', currentScreen: 'vault-screen', isContentEditable: true }),
    null,
  );
  assert.equal(
    shouldHandlePaneShortcut({ key: '[', currentScreen: 'vault-screen', ctrlKey: true }),
    null,
  );
  assert.equal(
    shouldHandlePaneShortcut({ key: ']', currentScreen: 'vault-screen', metaKey: true }),
    null,
  );
  assert.equal(
    shouldHandlePaneShortcut({ key: ']', currentScreen: 'vault-screen', altKey: true }),
    null,
  );
  assert.equal(
    shouldHandlePaneShortcut({ key: '[', currentScreen: 'vault-screen', defaultPrevented: true }),
    null,
  );
});

test('formatAuditEvent formats real daemon events and falls back cleanly', () => {
  const useEvent = formatAuditEvent({
    ts: '2026-12-14T00:00:00.000Z',
    event: 'mcp_use',
    name: 'API_KEY',
    project: 'acme-api',
    agent: 'codex-agent',
    origin: 'https://api.example.com',
    status: 200,
    durationMs: 42,
  });
  assert.equal(useEvent.label, 'MCP HTTP call');
  assert.equal(useEvent.tone, 'ok');
  assert.match(useEvent.detail, /API_KEY/);
  assert.match(useEvent.detail, /HTTP 200/);
  assert.match(useEvent.detail, /42ms/);

  const integrity = formatAuditEvent({ event: 'vault_integrity_failure', name: 'TAMPERED' });
  assert.equal(integrity.tone, 'danger');
  assert.match(integrity.detail, /TAMPERED/);

  const locked = formatAuditEvent({ event: 'vault_lock', reason: 'manual' });
  assert.equal(locked.tone, 'warn');
  assert.equal(locked.detail, 'manual');

  const unknown = formatAuditEvent({ event: 'custom_event' });
  assert.deepEqual(unknown, { label: 'custom_event', detail: '', tone: 'neutral' });
});

test('public/index.html renders the NeuroSync BaseVault 3-pane cockpit with zero dead links', async () => {
  const html = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(html, /NeuroSync/);
  assert.match(html, /BaseVault/);
  assert.doesNotMatch(html, /href="#"/);
  assert.doesNotMatch(html, /drop-shadow/);
  assert.match(html, /Copy value \(clears in 40s\)/);
  assert.match(html, /id="agent-token-dialog" class="dialog wide-dialog"/);
  assert.match(html, /display clears after 40s/i);
  assert.match(html, /step-up\s+authorization expires after 120s/i);
  for (const id of [
    'basevault-logo',
    'toggle-left-pane',
    'toggle-right-pane',
    'topbar-scope-pill',
    'left-pane',
    'center-pane',
    'right-pane',
    'active-agents-count',
    'active-methods-list',
    'inspector-posture',
    'inspector-secret',
    'inspector-audit',
    'audit-refresh',
    'pane-backdrop',
  ]) {
    assert.ok(html.includes(`id="${id}"`), `index.html must include #${id}`);
  }
});

test('public/styles.css contains zero backdrop-filter declarations for edge performance', async () => {
  const css = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'styles.css'), 'utf8');
  assert.doesNotMatch(css, /backdrop-filter/i);
});

test('public/styles.css themes native scrollbars and syncs layout to the topbar height', async () => {
  const css = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'styles.css'), 'utf8');
  assert.match(css, /:root \{[^}]*color-scheme: light;/s);
  assert.match(css, /:root\[data-theme="dark"\] \{[^}]*color-scheme: dark;/s);
  assert.match(css, /--topbar-h: 64px/);
  assert.match(css, /top: calc\(var\(--topbar-h\) \+ 20px\)/);
  assert.match(css, /top: var\(--topbar-h\);/);
  assert.match(css, /max-height: 132px;\s*overflow-y: auto;/);
});

test('shell tab, density mode, and scaffold audit label helpers behave cleanly', () => {
  assert.equal(DENSITY_STORAGE_KEY, 'neurosync.basevault.density');
  assert.equal(normalizeShellTab('setup'), 'setup');
  assert.equal(normalizeShellTab('dashboard'), 'dashboard');
  assert.equal(normalizeShellTab('other'), 'dashboard');
  assert.equal(normalizeShellTab(null), 'dashboard');

  assert.equal(parseDensityMode('simple'), 'simple');
  assert.equal(parseDensityMode('dev'), 'dev');
  assert.equal(parseDensityMode(null), 'dev');
  assert.equal(parseDensityMode('unknown'), 'dev');

  const scaffolded = formatAuditEvent({ event: 'mcp_scaffold', name: 'API_KEY', project: 'Alpha' });
  assert.equal(scaffolded.label, 'MCP scaffolded secret');
  assert.equal(scaffolded.tone, 'warn');
  assert.match(scaffolded.detail, /API_KEY/);
  assert.match(scaffolded.detail, /Alpha/);
});

test('summarizePendingSecrets and countScopeFilterBuckets track cross-scope totals and project dots', () => {
  const secrets = [
    { id: '1', name: 'DEMO_WEBHOOK_SECRET', projectId: null, status: 'pending' },
    { id: '2', name: 'EXAMPLE_API_KEY', projectId: null, status: 'ready' },
    { id: '3', name: 'STAGING_OAUTH_KEY', projectId: 'proj-a', status: 'pending' },
    { id: '4', name: 'ALPHA_TOKEN', projectId: 'proj-a', status: 'ready' },
    { id: '5', name: 'SANDBOX_SIGNING_KEY', projectId: 'proj-b', status: 'pending' },
    { id: '6', name: 'CLIENT_DEMO_KEY', projectId: 'proj-c', status: 'ready' },
  ];

  const globalSummary = summarizePendingSecrets(secrets, 'global');
  assert.equal(globalSummary.totalPending, 3);
  assert.equal(globalSummary.inScopePending, 1);
  assert.deepEqual([...globalSummary.pendingProjectIds].sort(), ['global', 'proj-a', 'proj-b']);

  const alphaSummary = summarizePendingSecrets(secrets, 'proj-a');
  assert.equal(alphaSummary.totalPending, 3);
  assert.equal(alphaSummary.inScopePending, 2);

  assert.deepEqual(countScopeFilterBuckets(secrets, 'global'), {
    all: 2,
    pendingTotal: 3,
    ready: 1,
  });
  assert.deepEqual(countScopeFilterBuckets(secrets, 'proj-a'), {
    all: 4,
    pendingTotal: 3,
    ready: 2,
  });
  assert.deepEqual(countScopeFilterBuckets(secrets, 'proj-c'), {
    all: 3,
    pendingTotal: 3,
    ready: 2,
  });
});

test('filterSecretsByQueue handles All, cross-scope Needs Secret, Ready, and deterministic sorting', () => {
  const projects = [
    { id: 'proj-a', name: 'Alpha App' },
    { id: 'proj-b', name: 'Beta Site' },
  ];
  const secrets = [
    { id: '4', name: 'ZEBRA_KEY', projectId: null, status: 'ready' },
    { id: '1', name: 'DEMO_WEBHOOK', projectId: null, status: 'pending' },
    { id: '3', name: 'SANDBOX_KEY', projectId: 'proj-b', status: 'pending' },
    { id: '2', name: 'ALPHA_OAUTH', projectId: 'proj-a', status: 'pending' },
    { id: '5', name: 'BETA_READY', projectId: 'proj-b', status: 'ready' },
  ];

  assert.equal(isPendingSecret(secrets[1]), true);
  assert.equal(isPendingSecret(secrets[0]), false);
  assert.equal(normalizeQueueFilter('pending'), 'pending');
  assert.equal(normalizeQueueFilter('ready'), 'ready');
  assert.equal(normalizeQueueFilter('other'), 'all');

  const globalAll = filterSecretsByQueue(secrets, {
    selectedProjectId: 'global',
    queueFilter: 'all',
    projects,
  });
  assert.deepEqual(
    globalAll.map((s) => s.name),
    ['DEMO_WEBHOOK', 'ZEBRA_KEY'],
  );

  const crossPending = filterSecretsByQueue(secrets, {
    selectedProjectId: 'global',
    queueFilter: 'pending',
    projects,
  });
  assert.deepEqual(
    crossPending.map((s) => s.name),
    ['DEMO_WEBHOOK', 'ALPHA_OAUTH', 'SANDBOX_KEY'],
  );

  const filteredPending = filterSecretsByQueue(secrets, {
    selectedProjectId: 'global',
    queueFilter: 'pending',
    query: 'oauth',
    projects,
  });
  assert.deepEqual(
    filteredPending.map((s) => s.name),
    ['ALPHA_OAUTH'],
  );

  const betaReady = filterSecretsByQueue(secrets, {
    selectedProjectId: 'proj-b',
    queueFilter: 'ready',
    projects,
  });
  assert.deepEqual(
    betaReady.map((s) => s.name),
    ['BETA_READY', 'ZEBRA_KEY'],
  );
});

test('buildDeleteProjectMessage warns cleanly for empty, ready-only, pending-only, and mixed projects', () => {
  const emptyMsg = buildDeleteProjectMessage('Demo', { readyCount: 0, pendingCount: 0 });
  assert.match(emptyMsg, /empty and will be removed/i);

  const readyMsg = buildDeleteProjectMessage('Demo', { readyCount: 2, pendingCount: 0 });
  assert.match(readyMsg, /2 ready secrets/i);
  assert.match(readyMsg, /Global/i);
  assert.doesNotMatch(readyMsg, /permanently deleted/);

  const pendingMsg = buildDeleteProjectMessage('Demo', { readyCount: 0, pendingCount: 1 });
  assert.match(pendingMsg, /1 pending \(Needs Secret\) scaffold will be permanently deleted/);
  assert.match(pendingMsg, /not move to Global/);

  const mixedMsg = buildDeleteProjectMessage('Demo', { readyCount: 3, pendingCount: 2 });
  assert.match(mixedMsg, /3 ready secrets move to the Global scope/);
  assert.match(mixedMsg, /2 pending \(Needs Secret\) scaffolds will be permanently deleted/);
});

test('selectUnlockCopy toggles cleanly between Vault Locked and UI Session Timed Out', () => {
  const vaultLocked = selectUnlockCopy({ locked: true, stepUpRequired: true });
  assert.equal(vaultLocked.state, 'vaultLocked');
  assert.equal(vaultLocked.badge, 'Vault Locked');
  assert.equal(vaultLocked.badgeTone, 'danger');
  assert.equal(vaultLocked.cta, 'Unlock Vault');
  assert.equal(vaultLocked.reauth, false);

  const timedOut = selectUnlockCopy({ locked: false, stepUpRequired: true });
  assert.equal(timedOut.state, 'uiTimedOut');
  assert.equal(timedOut.badge, 'UI Session Timed Out');
  assert.equal(timedOut.badgeTone, 'warn');
  assert.equal(timedOut.cta, 'Unlock UI');
  assert.equal(timedOut.reauth, true);
});

test('UI templates and DOM scripts remain XSS-safe with zero clear button or unsafe HTML injection', async () => {
  const app = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'app.js'), 'utf8');
  const html = await fs.readFile(path.join(import.meta.dirname, '..', 'public', 'index.html'), 'utf8');

  assert.doesNotMatch(app, /\.innerHTML\s*=/);
  assert.doesNotMatch(app, /insertAdjacentHTML/);
  assert.doesNotMatch(app, /inspector-clear-secret/);
  assert.doesNotMatch(html, /inspector-clear-secret/);

  // Untrusted script-like metadata stays inert literal text in pure helpers.
  const untrusted = '<script>alert(1)</script><img src=x onerror=alert(2)>';
  const msg = buildDeleteProjectMessage(untrusted, { readyCount: 1, pendingCount: 1 });
  assert.ok(msg.includes(untrusted));
  const audit = formatAuditEvent({ event: 'mcp_scaffold', name: untrusted, agent: untrusted });
  assert.ok(audit.detail.includes(untrusted));
});
