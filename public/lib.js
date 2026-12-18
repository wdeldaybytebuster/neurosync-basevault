// DOM-free helpers shared by the browser app and its unit tests.
// Keep this module free of `document`/`window` access so Node can import it.

/**
 * Chooses which scope the secret dialog opens with.
 *
 * - Editing must keep the secret's own scope. In particular, editing a Global
 *   secret while a project is selected must stay Global (`null`), otherwise
 *   saving would silently move the secret into that project.
 * - Creating defaults to the scope the user is currently viewing; the Global
 *   scope is represented by `null` throughout the app.
 */
export function defaultProjectForDialog(mode, secretProjectId, selectedProjectId) {
  if (mode === 'edit') return secretProjectId ?? null;
  if (selectedProjectId === undefined || selectedProjectId === null || selectedProjectId === 'global') {
    return null;
  }
  return selectedProjectId;
}

/**
 * Milliseconds left before a reveal countdown ends. Accepts a number or an ISO
 * timestamp and never returns a negative value, so callers can render `0:00`
 * without special-casing an expired deadline.
 */
export function countdownRemainingMs(expiresAt, now = Date.now()) {
  const end = typeof expiresAt === 'number' ? expiresAt : Date.parse(expiresAt);
  if (!Number.isFinite(end)) return 0;
  return Math.max(0, end - now);
}

/** Formats a remaining duration as `m:ss`, rounding up so it hits 0:00 at expiry. */
export function formatCountdown(remainingMs) {
  const totalSeconds = Number.isFinite(remainingMs)
    ? Math.max(0, Math.ceil(remainingMs / 1000))
    : 0;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${String(seconds).padStart(2, '0')}`;
}

/** Convenience wrapper used by the reveal timer. */
export function countdownLabel(expiresAt, now = Date.now()) {
  return formatCountdown(countdownRemainingMs(expiresAt, now));
}

export function isCountdownExpired(expiresAt, now = Date.now()) {
  return countdownRemainingMs(expiresAt, now) <= 0;
}

/**
 * Case-insensitive secret name filter. Returns a copy so callers can sort or
 * mutate the result without touching application state.
 */
export function filterSecrets(secrets, query) {
  const list = Array.isArray(secrets) ? secrets.slice() : [];
  const needle = typeof query === 'string' ? query.trim().toLowerCase() : '';
  if (!needle) return list;
  return list.filter((secret) => String(secret?.name ?? '').toLowerCase().includes(needle));
}

export function agentStatus(agent) {
  return agent?.revokedAt ? 'revoked' : 'active';
}

export function agentStatusLabel(agent) {
  return agentStatus(agent) === 'active' ? 'Active' : 'Revoked';
}

/** Stable short prefix for a token id; never exposes the full token. */
export function tokenIdPrefix(tokenId, length = 8) {
  if (typeof tokenId !== 'string') return '';
  return tokenId.slice(0, Math.max(0, length));
}

/** Pure relative-time label for `lastUsedAt`. */
export function formatLastUsed(value, now = Date.now()) {
  if (!value) return 'Never used';
  const then = Date.parse(value);
  if (!Number.isFinite(then)) return 'Never used';
  const elapsed = Math.max(0, now - then);
  const seconds = Math.floor(elapsed / 1000);
  if (seconds < 60) return 'Just now';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/** Full metadata label: "Never used" or "Used 5m ago" (never "Used Never used"). */
export function formatUsedLabel(value, now = Date.now()) {
  const label = formatLastUsed(value, now);
  return label === 'Never used' ? label : `Used ${label}`;
}

/**
 * A 401 is session loss only when the server says the UI session or step-up
 * token expired. Other 401s (BAD_CREDENTIAL, LOCKED) are actionable in the
 * dialog that triggered them, so they must not tear down the whole screen.
 */
export function isSessionLoss(error) {
  return (
    error?.status === 401 &&
    (error.code === 'STEP_UP_REQUIRED' || error.code === 'SESSION_REQUIRED')
  );
}

// One origin per entry, deliberately. Selecting a preset adds one exact origin
// to the secret; adding a whole provider in one click would widen an allowlist
// past what the secret actually needs.
export const ORIGIN_PRESETS = Object.freeze([
  { provider: 'Cloudflare', items: [['https://api.cloudflare.com', 'REST API']] },
  {
    provider: 'GitHub',
    items: [
      ['https://api.github.com', 'REST API'],
      ['https://uploads.github.com', 'release assets'],
      ['https://raw.githubusercontent.com', 'raw file reads'],
    ],
  },
  { provider: 'Anthropic', items: [['https://api.anthropic.com', 'Messages API']] },
  { provider: 'OpenAI', items: [['https://api.openai.com', 'REST API']] },
  { provider: 'Stripe', items: [['https://api.stripe.com', 'REST API']] },
  {
    provider: 'Slack',
    items: [
      ['https://slack.com', 'Web API'],
      ['https://hooks.slack.com', 'incoming webhooks'],
    ],
  },
  { provider: 'Discord', items: [['https://discord.com', 'API and webhooks']] },
  { provider: 'Twilio', items: [['https://api.twilio.com', 'REST API']] },
  { provider: 'Resend', items: [['https://api.resend.com', 'email API']] },
  { provider: 'SendGrid', items: [['https://api.sendgrid.com', 'email API']] },
  { provider: 'Vercel', items: [['https://api.vercel.com', 'REST API']] },
  {
    provider: 'Google APIs',
    items: [
      ['https://www.googleapis.com', 'REST APIs'],
      ['https://oauth2.googleapis.com', 'token exchange'],
    ],
  },
  {
    provider: 'Hugging Face',
    items: [
      ['https://huggingface.co', 'Hub API, webhooks, and /mcp'],
      ['https://router.huggingface.co', 'Inference Providers'],
      ['https://api.endpoints.huggingface.cloud', 'Inference Endpoints'],
      ['https://datasets-server.huggingface.co', 'Datasets Server'],
    ],
  },
]);

/**
 * Harnesses supported by `Secrets connect`. Kept in sync with
 * HARNESSES in src/connect.mjs; the dialog only needs id and label.
 */
export const CONNECT_HARNESSES = Object.freeze([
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

export const GENERIC_FORMATS = Object.freeze(['json', 'toml', 'yaml']);

const CONNECT_HARNESS_ALIASES = Object.freeze({ agy: 'antigravity', copilot: 'vscode' });

export function resolveConnectHarnessId(harness) {
  const raw = String(harness ?? '').trim().toLowerCase();
  const normalized = Object.prototype.hasOwnProperty.call(CONNECT_HARNESS_ALIASES, raw)
    ? CONNECT_HARNESS_ALIASES[raw]
    : raw;
  return CONNECT_HARNESSES.some((item) => item.id === normalized)
    ? normalized
    : CONNECT_HARNESSES[0].id;
}

export function connectHarnessLabel(harness) {
  const id = resolveConnectHarnessId(harness);
  return CONNECT_HARNESSES.find((item) => item.id === id)?.label ?? CONNECT_HARNESSES[0].label;
}

export function shellQuote(value) {
  const text = String(value ?? '');
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/**
 * Terminal command that writes the harness config (or prints a snippet for
 * `generic`). By default it omits `--token` so the CLI prompts with hidden
 * input and keeps the raw token out of shell history and `/proc/<pid>/cmdline`.
 * Callers can opt into inline `--token` via `{ includeToken: true }`.
 */
export function connectCommand(harness, token = '', { format = 'json', includeToken = false } = {}) {
  const id = resolveConnectHarnessId(harness);
  const fmt = GENERIC_FORMATS.includes(format) ? format : 'json';
  const value = String(token ?? '').trim();
  if (id === 'generic') {
    const base = `Secrets connect generic --print --format ${fmt}`;
    return includeToken && value ? `${base} --with-token --token ${shellQuote(value)}` : base;
  }
  if (!includeToken || !value) return `Secrets connect ${id}`;
  return `Secrets connect ${id} --token ${shellQuote(value)}`;
}

/** Masks each non-newline character with a bullet for cross-browser preview. */
export function maskSecretPreview(value) {
  return String(value ?? '').replace(/[^\r\n]/g, '•');
}

/**
 * Natural-language prompt for the coding agent. It deliberately contains no
 * token: the agent runs `Secrets connect` and the CLI asks for the token with
 * a hidden prompt, so the secret never enters the transcript.
 */
export function selfSetupPrompt(harness, { format = 'json' } = {}) {
  const id = resolveConnectHarnessId(harness);
  const fmt = GENERIC_FORMATS.includes(format) ? format : 'json';
  const label = connectHarnessLabel(id);
  if (id === 'generic') {
    return [
      'Configure the Secrets MCP server for this coding harness on this machine.',
      '',
      '1. Find where this client stores its MCP server configuration:',
      '   - If it uses JSON or TOML, run this in an interactive terminal:',
      '     Secrets connect generic --path <mcp-config-file>',
      '     When it prints "Agent token (input hidden):", pause so I can paste the token I saved from the Secrets web UI.',
      `   - Otherwise (for example YAML or a manual UI), run: Secrets connect generic --print --format ${fmt}`,
      '     It prints a template snippet containing <PASTE_YOUR_SVA_TOKEN_HERE> (supported formats: json, toml, yaml); tell me which file to paste my token into locally.',
      '2. Never ask me to paste the agent token into this chat, a command line flag, or a scratch file.',
      '3. If the command is not on PATH, look for it at ~/.local/bin/BaseVault or ~/.local/bin/Secrets.',
      '4. Report the configuration file path, whether the MCP handshake verified, and any error verbatim.',
      '',
      'Never print the token, never write it to a file yourself, and never include it in your reply.',
    ].join('\n');
  }
  const extraNote =
    id === 'antigravity'
      ? '   (The short alias "Secrets connect agy" is also accepted.)'
      : id === 'vscode'
        ? '   (The short alias "Secrets connect copilot" is also accepted.)'
        : id === 'cline' || id === 'roo'
          ? '   (Pass --path <file> if your editor uses a non-default profile path.)'
          : id === 'zed'
            ? '   (If your Zed settings.json contains comments, run "Secrets connect zed --print" and paste the snippet.)'
            : null;
  const lines = [
    `Configure the Secrets MCP server for ${label} on this machine.`,
    '',
    '1. Run this command in a terminal:',
    `   Secrets connect ${id}`,
  ];
  if (extraNote) lines.push(extraNote);
  lines.push(
    '2. When it prints "Agent token (input hidden):", paste the token I saved from the Secrets web UI.',
    '   The prompt does not echo input; do not paste the token into this chat, a command line flag, or a file.',
    '3. If the command is not on PATH, look for it at ~/.local/bin/BaseVault or ~/.local/bin/Secrets.',
    '4. Report the configuration file path it printed, whether the MCP handshake verified, and any error verbatim.',
    '',
    'Never print the token, never write it to a file, and never include it in your reply.',
  );
  return lines.join('\n');
}

/* ------------------------------------------------------------------ */
/* NeuroSync BaseVault 3-pane cockpit helpers                          */
/* ------------------------------------------------------------------ */

export const PANE_STORAGE_KEY = 'neurosync.basevault.panes';
export const DENSITY_STORAGE_KEY = 'neurosync.basevault.density';

export function normalizeShellTab(value) {
  return value === 'setup' ? 'setup' : 'dashboard';
}

export function parseDensityMode(value) {
  return value === 'simple' ? 'simple' : 'dev';
}

export function parsePaneState(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { leftCollapsed: false, rightCollapsed: false };
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { leftCollapsed: false, rightCollapsed: false };
    }
    return {
      leftCollapsed: Boolean(parsed.leftCollapsed),
      rightCollapsed: Boolean(parsed.rightCollapsed),
    };
  } catch {
    return { leftCollapsed: false, rightCollapsed: false };
  }
}

export function serializePaneState(state) {
  return JSON.stringify({
    leftCollapsed: Boolean(state?.leftCollapsed),
    rightCollapsed: Boolean(state?.rightCollapsed),
  });
}

export function shouldHandlePaneShortcut({
  key,
  targetTagName = '',
  isContentEditable = false,
  ctrlKey = false,
  metaKey = false,
  altKey = false,
  defaultPrevented = false,
  dialogOpen = false,
  currentScreen = '',
} = {}) {
  if (defaultPrevented || ctrlKey || metaKey || altKey || dialogOpen) return null;
  if (currentScreen !== 'vault-screen') return null;
  if (isContentEditable) return null;
  const tag = String(targetTagName).toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return null;
  if (key === '[') return 'left';
  if (key === ']') return 'right';
  return null;
}

const AUDIT_LABELS = Object.freeze({
  daemon_start: ['Daemon started', 'neutral'],
  daemon_stop: ['Daemon stopped', 'neutral'],
  vault_create: ['Vault created', 'ok'],
  vault_unlock: ['Vault unlocked', 'ok'],
  vault_unlock_failed: ['Unlock failed', 'danger'],
  vault_lock: ['Vault locked', 'warn'],
  vault_lock_deferred: ['Lock draining', 'warn'],
  vault_lock_forced: ['Lock forced', 'warn'],
  ui_step_up: ['UI verified', 'ok'],
  ui_step_up_failed: ['UI verify failed', 'danger'],
  ui_session_lock: ['UI locked', 'neutral'],
  secret_create: ['Secret created', 'ok'],
  secret_scaffold: ['Secret requested', 'warn'],
  secret_update: ['Secret updated', 'neutral'],
  secret_delete: ['Secret deleted', 'warn'],
  secret_reveal: ['Secret revealed', 'warn'],
  project_create: ['Project created', 'ok'],
  project_rename: ['Project renamed', 'neutral'],
  project_delete: ['Project deleted', 'warn'],
  agent_create: ['Agent issued', 'ok'],
  agent_update: ['Agent updated', 'neutral'],
  agent_revoke: ['Agent revoked', 'warn'],
  agent_delete: ['Agent deleted', 'warn'],
  credential_rotate: ['Credential rotated', 'warn'],
  mcp_list: ['MCP listed secrets', 'neutral'],
  mcp_scaffold: ['MCP scaffolded secret', 'warn'],
  mcp_scaffold_failed: ['MCP scaffold failed', 'danger'],
  mcp_use: ['MCP HTTP call', 'ok'],
  mcp_use_failed: ['MCP HTTP failed', 'danger'],
  mcp_git_clone: ['MCP git clone', 'neutral'],
  mcp_git_clone_ok: ['MCP clone complete', 'ok'],
  mcp_git_clone_failed: ['MCP clone failed', 'danger'],
  vault_integrity_failure: ['Integrity failure', 'danger'],
  vault_migrate: ['Vault migrated', 'ok'],
});

export function formatAuditEvent(entry) {
  const event = typeof entry?.event === 'string' ? entry.event : 'unknown';
  const [label, tone] = AUDIT_LABELS[event] ?? [event, 'neutral'];
  const parts = [];
  if (Array.isArray(entry?.secretNames) && entry.secretNames.length > 1) {
    parts.push(entry.secretNames.join(', '));
  } else if (typeof entry?.name === 'string' && entry.name) {
    parts.push(entry.name);
  }
  if (typeof entry?.project === 'string' && entry.project) parts.push(entry.project);
  if (typeof entry?.newName === 'string' && entry.newName) parts.push(`-> ${entry.newName}`);
  if (typeof entry?.agent === 'string' && entry.agent) parts.push(entry.agent);
  if (typeof entry?.origin === 'string' && entry.origin) parts.push(entry.origin);
  if (typeof entry?.status === 'number') parts.push(`HTTP ${entry.status}`);
  if (typeof entry?.code === 'string' && entry.code) parts.push(entry.code);
  if (typeof entry?.method === 'string' && entry.method) parts.push(entry.method);
  if (typeof entry?.from === 'string' && typeof entry?.to === 'string') {
    parts.push(`${entry.from} -> ${entry.to}`);
  }
  if (entry?.rotateMasterKey === true) parts.push('master key');
  if (Array.isArray(entry?.methods) && entry.methods.length > 0) {
    parts.push(entry.methods.join(', '));
  }
  if (typeof entry?.port === 'number') parts.push(`127.0.0.1:${entry.port}`);
  if (typeof entry?.reason === 'string' && entry.reason) parts.push(entry.reason);
  if (typeof entry?.purpose === 'string' && entry.purpose) parts.push(entry.purpose);
  if (typeof entry?.durationMs === 'number') parts.push(`${entry.durationMs}ms`);
  return {
    label,
    detail: parts.join(' · '),
    tone,
  };
}

/* ------------------------------------------------------------------ */
/* Needs Secret queue, deleteProject warning, and dual-state unlock     */
/* ------------------------------------------------------------------ */

export function isPendingSecret(secret) {
  return secret?.status === 'pending';
}

export function normalizeQueueFilter(value) {
  if (value === 'pending' || value === 'ready') return value;
  return 'all';
}

function isSecretInActiveScope(secret, selectedProjectId) {
  if (!secret || typeof secret !== 'object') return false;
  if (selectedProjectId === undefined || selectedProjectId === null || selectedProjectId === 'global') {
    return secret.projectId === null || secret.projectId === undefined;
  }
  return secret.projectId === selectedProjectId || secret.projectId === null || secret.projectId === undefined;
}

export function summarizePendingSecrets(secrets, selectedProjectId = 'global') {
  const list = Array.isArray(secrets) ? secrets : [];
  let totalPending = 0;
  let inScopePending = 0;
  const pendingProjectIds = new Set();

  for (const secret of list) {
    if (!isPendingSecret(secret)) continue;
    totalPending += 1;
    if (isSecretInActiveScope(secret, selectedProjectId)) {
      inScopePending += 1;
    }
    pendingProjectIds.add(secret.projectId ?? 'global');
  }

  return {
    totalPending,
    inScopePending,
    pendingProjectIds,
  };
}

export function countScopeFilterBuckets(secrets, selectedProjectId = 'global') {
  const list = Array.isArray(secrets) ? secrets : [];
  let all = 0;
  let ready = 0;
  let pendingTotal = 0;

  for (const secret of list) {
    const pending = isPendingSecret(secret);
    if (pending) pendingTotal += 1;
    if (isSecretInActiveScope(secret, selectedProjectId)) {
      all += 1;
      if (!pending) ready += 1;
    }
  }

  return { all, pendingTotal, ready };
}

export function filterSecretsByQueue(
  secrets,
  { selectedProjectId = 'global', queueFilter = 'all', query = '', projects = [] } = {},
) {
  const list = Array.isArray(secrets) ? secrets : [];
  const mode = normalizeQueueFilter(queueFilter);
  const projectMap = new Map();
  for (const project of Array.isArray(projects) ? projects : []) {
    if (project?.id) projectMap.set(project.id, String(project.name ?? ''));
  }

  let pool;
  if (mode === 'pending') {
    pool = list.filter((secret) => isPendingSecret(secret));
  } else {
    pool = list.filter((secret) => {
      if (!isSecretInActiveScope(secret, selectedProjectId)) return false;
      if (mode === 'ready' && isPendingSecret(secret)) return false;
      return true;
    });
  }

  const filtered = filterSecrets(pool, query);
  if (mode === 'pending') {
    return filtered.sort((a, b) => {
      const aGlobal = a.projectId == null;
      const bGlobal = b.projectId == null;
      if (aGlobal !== bGlobal) return aGlobal ? -1 : 1;
      if (!aGlobal && !bGlobal) {
        const aScope = projectMap.get(a.projectId) ?? '';
        const bScope = projectMap.get(b.projectId) ?? '';
        const scopeCmp = aScope.localeCompare(bScope);
        if (scopeCmp !== 0) return scopeCmp;
      }
      return String(a.name ?? '').localeCompare(String(b.name ?? ''));
    });
  }

  if (mode === 'all') {
    return filtered.sort((a, b) => {
      const aPending = isPendingSecret(a);
      const bPending = isPendingSecret(b);
      if (aPending !== bPending) return aPending ? -1 : 1;
      return String(a.name ?? '').localeCompare(String(b.name ?? ''));
    });
  }

  return filtered.sort((a, b) => String(a.name ?? '').localeCompare(String(b.name ?? '')));
}

export function buildDeleteProjectMessage(projectName, { readyCount = 0, pendingCount = 0 } = {}) {
  const safeName = String(projectName ?? 'Project');
  const ready = Math.max(0, Number(readyCount) || 0);
  const pending = Math.max(0, Number(pendingCount) || 0);
  const readyNoun = ready === 1 ? 'ready secret' : 'ready secrets';
  const pendingNoun = pending === 1 ? 'pending (Needs Secret) scaffold' : 'pending (Needs Secret) scaffolds';

  if (ready === 0 && pending === 0) {
    return `The project "${safeName}" is empty and will be removed.`;
  }
  if (pending === 0) {
    return `The project "${safeName}" is removed. Its ${ready} ${readyNoun} ${
      ready === 1 ? 'is' : 'are'
    } not deleted — ${ready === 1 ? 'it moves' : 'they move'} to the Global scope and remain available to every project.`;
  }
  if (ready === 0) {
    return `The project "${safeName}" is removed. Its ${pending} ${pendingNoun} will be permanently deleted and will not move to Global.`;
  }
  return `The project "${safeName}" is removed. Its ${ready} ${readyNoun} move to the Global scope, while ${pending} ${pendingNoun} will be permanently deleted.`;
}

export function selectUnlockCopy({ locked = true, stepUpRequired = false } = {}) {
  if (!locked && stepUpRequired) {
    return {
      state: 'uiTimedOut',
      reauth: true,
      badge: 'UI Session Timed Out',
      badgeTone: 'warn',
      title: 'Session timed out — Confirm it is you',
      subtitle: 'Your vault remains unlocked for running agents. Re-verify to access the UI.',
      cta: 'Unlock UI',
    };
  }
  return {
    state: 'vaultLocked',
    reauth: false,
    badge: 'Vault Locked',
    badgeTone: 'danger',
    title: 'Unlock your vault',
    subtitle: 'Daemon master key is wiped from RAM. Authorized agents are paused until you unlock.',
    cta: 'Unlock Vault',
  };
}
