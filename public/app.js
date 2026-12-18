import {
  CONNECT_HARNESSES,
  DENSITY_STORAGE_KEY,
  ORIGIN_PRESETS,
  PANE_STORAGE_KEY,
  agentStatus,
  agentStatusLabel,
  buildDeleteProjectMessage,
  connectCommand,
  countScopeFilterBuckets,
  countdownRemainingMs,
  defaultProjectForDialog,
  filterSecretsByQueue,
  formatAuditEvent,
  formatCountdown,
  formatLastUsed,
  formatUsedLabel,
  isPendingSecret,
  isSessionLoss,
  maskSecretPreview,
  normalizeQueueFilter,
  normalizeShellTab,
  parseDensityMode,
  parsePaneState,
  selectUnlockCopy,
  selfSetupPrompt,
  serializePaneState,
  shouldHandlePaneShortcut,
  summarizePendingSecrets,
  tokenIdPrefix,
} from './lib.js';

const $ = (id) => document.getElementById(id);

const REVEAL_DISPLAY_MS = 40 * 1000;
const THEME_KEY = 'secrets-theme';

const state = {
  csrf: null,
  exists: false,
  locked: true,
  methods: [],
  projects: [],
  secrets: [],
  agents: [],
  selectedProjectId: 'global',
  lockTimeoutMs: 10 * 60 * 1000,
  revealWindowMs: 120 * 1000,
  stepUpRequired: false,
  reauthMode: false,
  editingSecret: null,
  projectDialogMode: null,
  projectDialogId: null,
  pendingKeyCode: null,
  pendingAgentToken: null,
  agentDialogMode: 'create',
  agentDialogId: null,
  rotateCurrentMethod: 'passphrase',
  rotateNextMethod: 'passphrase',
  rotateSecondaryAction: 'regenerateRecovery',
  pendingRotationKeyCode: null,
  pendingReveal: null,
  reveal: null,
  currentScreen: 'loading-screen',
  search: '',
  posture: null,
  inspectedSecretId: null,
  auditEvents: [],
  panes: { leftCollapsed: false, rightCollapsed: false },
  mobileDrawer: null,
  activeTab: 'dashboard',
  density: 'dev',
  setupHarness: 'opencode',
  queueFilter: 'all',
  secretDialogMode: 'create',
  secretDialogEditMeta: false,
  unlockCta: 'Unlock Vault',
};

const SCREENS = [
  'loading-screen',
  'setup-screen',
  'unlock-screen',
  'keycode-screen',
  'vault-screen',
];

/* ------------------------------------------------------------------ */
/* API                                                                 */
/* ------------------------------------------------------------------ */

async function api(path, { method = 'GET', body, headers: extraHeaders = {} } = {}) {
  const headers = { ...extraHeaders };
  if (method !== 'GET' && state.csrf) headers['X-CSRF-Token'] = state.csrf;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }

  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status}).`);
    error.status = response.status;
    if (typeof payload.code === 'string') error.code = payload.code;
    if (Array.isArray(payload.collisions)) error.collisions = payload.collisions;
    throw error;
  }
  return payload;
}

/* ------------------------------------------------------------------ */
/* Screens and shared UI                                               */
/* ------------------------------------------------------------------ */

function isNarrowViewport() {
  return Boolean(window.matchMedia && window.matchMedia('(max-width: 767px)').matches);
}

/**
 * Publish the live .topbar height to CSS so the mobile drawers and backdrop
 * start below a wrapped header instead of underneath it.
 */
function syncTopbarHeight() {
  const topbar = document.querySelector('.topbar');
  if (!topbar) return;
  const height = Math.round(topbar.getBoundingClientRect().height);
  if (height > 0) {
    document.documentElement.style.setProperty('--topbar-h', `${height}px`);
  }
}

function watchTopbarHeight() {
  syncTopbarHeight();
  const topbar = document.querySelector('.topbar');
  if (topbar && typeof ResizeObserver === 'function') {
    new ResizeObserver(syncTopbarHeight).observe(topbar);
  }
  window.addEventListener('resize', syncTopbarHeight);
  window.addEventListener('orientationchange', syncTopbarHeight);
  if (document.fonts?.ready) {
    document.fonts.ready.then(syncTopbarHeight, () => {});
  }
}

function loadPaneState() {
  try {
    state.panes = parsePaneState(localStorage.getItem(PANE_STORAGE_KEY));
  } catch {
    state.panes = { leftCollapsed: false, rightCollapsed: false };
  }
}

function savePaneState() {
  try {
    localStorage.setItem(PANE_STORAGE_KEY, serializePaneState(state.panes));
  } catch {
    // Private browsing or disabled storage keeps pane state in memory.
  }
}

function loadDensityState() {
  try {
    state.density = parseDensityMode(localStorage.getItem(DENSITY_STORAGE_KEY));
  } catch {
    state.density = 'dev';
  }
}

function saveDensityState() {
  try {
    localStorage.setItem(DENSITY_STORAGE_KEY, state.density);
  } catch {
    // Private browsing or disabled storage keeps density state in memory.
  }
}

function applyDensity() {
  const screen = $('vault-screen');
  if (screen) screen.dataset.density = state.density;
  document.querySelectorAll('[data-density-mode]').forEach((button) => {
    const active = button.dataset.densityMode === state.density;
    button.classList.toggle('active', active);
    button.setAttribute('aria-pressed', String(active));
  });
}

function setDensity(mode) {
  state.density = parseDensityMode(mode);
  saveDensityState();
  applyDensity();
}

function updateTopbarScopePill() {
  const pill = $('topbar-scope-pill');
  const label = $('topbar-scope-name');
  const rightFooter = $('right-rail-active-filter');
  const project = selectedProject();
  const { totalPending } = summarizePendingSecrets(state.secrets, state.selectedProjectId);
  const crossScopePending = state.activeTab === 'dashboard' && state.queueFilter === 'pending';
  const scopeLabel =
    state.activeTab === 'setup'
      ? '(ignored)'
      : crossScopePending
        ? `All pending (${totalPending})`
        : project
          ? project.name
          : 'Global';
  if (label) label.textContent = scopeLabel;
  if (rightFooter) rightFooter.textContent = scopeLabel;
  if (pill) {
    pill.classList.toggle('is-ignored', state.activeTab === 'setup' || crossScopePending);
    pill.classList.toggle(
      'is-project',
      state.activeTab === 'dashboard' && !crossScopePending && Boolean(project),
    );
  }
}

function renderQueueChrome() {
  const { totalPending, inScopePending, pendingProjectIds } = summarizePendingSecrets(
    state.secrets,
    state.selectedProjectId,
  );
  const { all, pendingTotal, ready } = countScopeFilterBuckets(
    state.secrets,
    state.selectedProjectId,
  );

  const statusBtn = $('status-needs-secret');
  const statusText = $('status-needs-secret-text');
  if (statusBtn && statusText) {
    statusBtn.classList.toggle('hidden', totalPending === 0);
    statusBtn.classList.toggle(
      'is-active',
      state.activeTab === 'dashboard' && state.queueFilter === 'pending',
    );
    statusText.textContent =
      state.activeTab === 'setup'
        ? `Needs Secret · ${totalPending} total`
        : `Needs Secret · ${inScopePending} in scope · ${totalPending} total`;
  }

  if ($('filter-count-all')) $('filter-count-all').textContent = String(all);
  if ($('filter-count-pending')) $('filter-count-pending').textContent = String(pendingTotal);
  if ($('filter-count-ready')) $('filter-count-ready').textContent = String(ready);

  const pendingPill = $('filter-pending');
  if (pendingPill) pendingPill.classList.toggle('has-pending', pendingTotal > 0);
  document.querySelectorAll('[data-queue-filter]').forEach((button) => {
    const active = button.dataset.queueFilter === state.queueFilter;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  });

  const banner = $('pending-queue-banner');
  if (banner) {
    const showBanner = state.queueFilter === 'pending' && totalPending > 0;
    banner.classList.toggle('hidden', !showBanner);
    banner.textContent = showBanner
      ? `Showing all ${totalPending} scaffolded secret${
          totalPending === 1 ? '' : 's'
        } across all scopes — add a value to mark Ready.`
      : '';
  }

  const globalDot = $('global-pending-dot');
  if (globalDot) globalDot.classList.toggle('hidden', !pendingProjectIds.has('global'));
  return pendingProjectIds;
}

function setActiveTab(tab) {
  const next = normalizeShellTab(tab);
  state.activeTab = next;
  const screen = $('vault-screen');
  if (screen) screen.dataset.activeTab = next;

  const dashPanel = $('tab-panel-dashboard');
  const setupPanel = $('tab-panel-setup');
  if (dashPanel) dashPanel.classList.toggle('hidden', next !== 'dashboard');
  if (setupPanel) setupPanel.classList.toggle('hidden', next !== 'setup');

  document.querySelectorAll('[data-shell-tab]').forEach((button) => {
    const active = button.dataset.shellTab === next;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  });

  const ignoredBanner = $('setup-scope-ignored-banner');
  const scopesWrap = $('scopes-list-wrap');
  if (ignoredBanner) ignoredBanner.classList.toggle('hidden', next !== 'setup');
  if (scopesWrap) scopesWrap.classList.toggle('is-ignored-on-setup', next === 'setup');

  renderQueueChrome();
  updateTopbarScopePill();
  const center = $('center-pane');
  if (center) center.scrollTop = 0;
}

function renderSetupHarnessConnect() {
  const chips = $('setup-harness-chips');
  const cmdEl = $('setup-connect-command');
  if (!chips || !cmdEl) return;

  if (!CONNECT_HARNESSES.some((item) => item.id === state.setupHarness)) {
    state.setupHarness = CONNECT_HARNESSES[0]?.id || 'opencode';
  }

  chips.replaceChildren();
  for (const harness of CONNECT_HARNESSES) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'harness-chip';
    if (harness.id === state.setupHarness) button.classList.add('active');
    button.dataset.setupHarness = harness.id;
    button.textContent = harness.label;
    button.setAttribute('aria-pressed', String(harness.id === state.setupHarness));
    chips.appendChild(button);
  }

  cmdEl.textContent = connectCommand(state.setupHarness);
}

function anyDialogOpen() {
  return Boolean(document.querySelector('dialog[open]'));
}

function applyPaneLayout() {
  const screen = $('vault-screen');
  if (!screen) return;
  const narrow = isNarrowViewport();
  screen.dataset.leftCollapsed = String(Boolean(state.panes.leftCollapsed));
  screen.dataset.rightCollapsed = String(Boolean(state.panes.rightCollapsed));
  screen.dataset.drawerLeft = narrow && state.mobileDrawer === 'left' ? 'open' : 'closed';
  screen.dataset.drawerRight = narrow && state.mobileDrawer === 'right' ? 'open' : 'closed';
  const backdrop = $('pane-backdrop');
  if (backdrop) {
    backdrop.classList.toggle('hidden', !narrow || !state.mobileDrawer);
  }
  const leftExpanded = narrow ? state.mobileDrawer === 'left' : !state.panes.leftCollapsed;
  const rightExpanded = narrow ? state.mobileDrawer === 'right' : !state.panes.rightCollapsed;
  const leftBtn = $('toggle-left-pane');
  const rightBtn = $('toggle-right-pane');
  if (leftBtn) leftBtn.setAttribute('aria-expanded', String(leftExpanded));
  if (rightBtn) rightBtn.setAttribute('aria-expanded', String(rightExpanded));
}

function togglePane(side) {
  if (side !== 'left' && side !== 'right') return;
  if (isNarrowViewport()) {
    state.mobileDrawer = state.mobileDrawer === side ? null : side;
    applyPaneLayout();
    return;
  }
  if (side === 'left') state.panes.leftCollapsed = !state.panes.leftCollapsed;
  else state.panes.rightCollapsed = !state.panes.rightCollapsed;
  savePaneState();
  applyPaneLayout();
}

function showScreen(id) {
  for (const screen of SCREENS) $(screen).classList.toggle('hidden', screen !== id);
  state.currentScreen = id;

  const statusPill = $('status-pill');
  const lockButton = $('lock-button');
  const lockUiButton = $('lock-ui-button');
  const leftToggle = $('toggle-left-pane');
  const rightToggle = $('toggle-right-pane');
  const scopePill = $('topbar-scope-pill');
  const shellTabs = $('shell-tabs');
  const densityToggle = $('density-toggle');
  const inVault = id === 'vault-screen';

  if (!inVault && state.mobileDrawer) state.mobileDrawer = null;
  if (leftToggle) leftToggle.classList.toggle('hidden', !inVault);
  if (rightToggle) rightToggle.classList.toggle('hidden', !inVault);
  if (scopePill) scopePill.classList.toggle('hidden', !inVault);
  if (shellTabs) shellTabs.classList.toggle('hidden', !inVault);
  if (densityToggle) densityToggle.classList.toggle('hidden', !inVault);

  if (id === 'vault-screen' || id === 'keycode-screen') {
    statusPill.classList.remove('hidden');
    statusPill.classList.add('is-unlocked');
    $('status-text').textContent = 'Unlocked';
    lockButton.classList.toggle('hidden', !inVault);
    lockUiButton.classList.toggle('hidden', !inVault);
  } else if (id === 'unlock-screen') {
    statusPill.classList.remove('hidden');
    statusPill.classList.remove('is-unlocked');
    $('status-text').textContent = 'Locked';
    lockButton.classList.add('hidden');
    lockUiButton.classList.add('hidden');
  } else {
    statusPill.classList.add('hidden');
    lockButton.classList.add('hidden');
    lockUiButton.classList.add('hidden');
  }
  applyPaneLayout();
}

let toastTimer = null;
function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
}

function showError(el, message) {
  el.textContent = message;
  el.classList.remove('hidden');
}

function clearError(el) {
  el.textContent = '';
  el.classList.add('hidden');
}

function formatTimeout(ms) {
  const minutes = Math.round(ms / 60000);
  if (minutes >= 1) return `${minutes} minute${minutes === 1 ? '' : 's'}`;
  const seconds = Math.max(1, Math.round(ms / 1000));
  return `${seconds} second${seconds === 1 ? '' : 's'}`;
}

function formatDate(iso) {
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    }).format(new Date(iso));
  } catch {
    return '';
  }
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const helper = document.createElement('textarea');
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.className = 'clipboard-helper';
    document.body.appendChild(helper);
    helper.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    helper.remove();
    return ok;
  }
}

function clearSensitiveState({ clearClipboard = false } = {}) {
  clearRevealState({ clearClipboard });
  if (clearClipboard) void clearClipboardOnLockBestEffort();
  state.secrets = [];
  state.projects = [];
  state.agents = [];
  state.posture = null;
  state.inspectedSecretId = null;
  state.auditEvents = [];
  state.mobileDrawer = null;
  state.editingSecret = null;
  state.pendingKeyCode = null;
  state.pendingAgentToken = null;
  state.pendingRotationKeyCode = null;
  state.locked = true;
  state.queueFilter = 'all';
  state.secretDialogMode = 'create';
  state.secretDialogEditMeta = false;
  for (const id of [
    'secret-dialog',
    'project-dialog',
    'confirm-dialog',
    'step-up-dialog',
    'reveal-dialog',
    'agents-dialog',
    'agent-dialog',
    'agent-token-dialog',
    'rotate-dialog',
    'rotate-keycode-dialog',
  ]) {
    const dialog = $(id);
    if (dialog?.open) dialog.close();
  }
  $('secret-value').value = '';
  if ($('secret-value-mirror')) $('secret-value-mirror').textContent = '';
  $('secret-allowed-origins').value = '';
  $('reveal-value').value = '';
  $('agent-token-value').textContent = '';
  if ($('agent-token-include-flag')) $('agent-token-include-flag').checked = false;
  $('unlock-passphrase').value = '';
  $('unlock-keycode').value = '';
  $('step-up-passphrase').value = '';
  $('step-up-keycode').value = '';
  $('rotate-current-passphrase').value = '';
  $('rotate-current-keycode').value = '';
  $('rotate-new-passphrase').value = '';
  $('rotate-confirm-passphrase').value = '';
  $('rotate-secondary-passphrase').value = '';
  $('rotate-keycode-value').textContent = '';
  resetPasswordToggle('unlock-keycode');
  resetPasswordToggle('step-up-keycode');
  resetPasswordToggle('rotate-current-keycode');
  $('secret-list').replaceChildren();
  $('project-list').replaceChildren();
  $('agents-list').replaceChildren();
  $('setup-agents-list')?.replaceChildren();
  $('secret-scaffold-origins')?.replaceChildren();
  $('inspector-secret-body')?.replaceChildren();
  $('inspector-audit-list')?.replaceChildren();
  $('active-methods-list')?.replaceChildren();
  $('status-needs-secret')?.classList.add('hidden');
  $('pending-queue-banner')?.classList.add('hidden');
  $('global-pending-dot')?.classList.add('hidden');
  if ($('active-agents-count')) $('active-agents-count').textContent = '0 active';
  $('global-count').textContent = '0';
  $('keycode-value').textContent = '';
  applyPaneLayout();
}

async function handleSessionLoss() {
  try {
    const session = await api('/api/session');
    applySession(session);
    if (session.locked) {
      clearSensitiveState();
      showUnlock(session);
      toast('Vault locked');
    } else if (session.stepUpRequired) {
      clearSensitiveState();
      showUnlock(session);
      toast('UI session timed out; re-verify to manage.');
    }
  } catch {
    // If the daemon is gone, surface the error in place.
    toast('Lost connection to the vault daemon.');
  }
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */

async function boot() {
  showScreen('loading-screen');
  $('loading-message').textContent = 'Opening vault…';
  $('boot-retry').classList.add('hidden');
  try {
    const session = await api('/api/session');
    applySession(session);
    if (!session.exists) {
      setupSetupForm();
      showScreen('setup-screen');
      $('setup-passphrase').focus();
    } else if (session.locked || session.stepUpRequired) {
      showUnlock(session);
    } else {
      await enterVault();
    }
  } catch (error) {
    $('loading-message').textContent =
      error.message || 'Could not reach the local vault daemon.';
    $('boot-retry').classList.remove('hidden');
  }
}

function applySession(session) {
  state.exists = Boolean(session.exists);
  state.locked = Boolean(session.locked);
  state.csrf = session.csrfToken || state.csrf;
  state.methods = Array.isArray(session.methods) ? session.methods : [];
  if (typeof session.uiIdleMs === 'number') {
    state.lockTimeoutMs = session.uiIdleMs;
    $('lock-timeout-label').textContent = formatTimeout(session.uiIdleMs);
  }
  if (typeof session.revealWindowMs === 'number') state.revealWindowMs = session.revealWindowMs;
  state.stepUpRequired = Boolean(session.stepUpRequired);
}

/* ------------------------------------------------------------------ */
/* Setup                                                               */
/* ------------------------------------------------------------------ */

let setupMethod = 'passphrase';

function selectSetupMethod(method) {
  setupMethod = method;
  document.querySelectorAll('[data-setup-method]').forEach((button) => {
    button.classList.toggle('active', button.dataset.setupMethod === method);
  });
  const passphraseMode = method === 'passphrase';
  $('setup-passphrase-fields').classList.toggle('hidden', !passphraseMode);
  $('setup-keycode-info').classList.toggle('hidden', passphraseMode);
  clearError($('setup-error'));
}

function setupSetupForm() {
  $('setup-form').reset();
  $('setup-recovery').checked = true;
  selectSetupMethod('passphrase');
  $('setup-submit').disabled = false;
}

function showKeyCodeScreen(keyCode) {
  state.pendingKeyCode = keyCode;
  $('keycode-value').textContent = keyCode;
  $('keycode-saved').checked = false;
  $('keycode-continue').disabled = true;
  showScreen('keycode-screen');
}

async function submitSetup(event) {
  event.preventDefault();
  clearError($('setup-error'));
  const button = $('setup-submit');
  let body;

  if (setupMethod === 'passphrase') {
    const passphrase = $('setup-passphrase').value;
    const confirmation = $('setup-confirm').value;
    if (passphrase.length < 12) {
      showError($('setup-error'), 'Passphrase must be at least 12 characters.');
      return;
    }
    if (passphrase !== confirmation) {
      showError($('setup-error'), 'Passphrases do not match.');
      return;
    }
    body = {
      method: 'passphrase',
      passphrase,
      withRecoveryKey: $('setup-recovery').checked,
    };
  } else {
    body = { method: 'keycode' };
  }

  button.disabled = true;
  button.textContent = 'Creating…';
  try {
    const result = await api('/api/setup', { method: 'POST', body });
    if (result.csrfToken) state.csrf = result.csrfToken;
    state.exists = true;
    state.locked = false;
    if (result.methods) state.methods = result.methods;
    $('setup-passphrase').value = '';
    $('setup-confirm').value = '';
    if (result.keyCode) {
      showKeyCodeScreen(result.keyCode);
    } else {
      state.pendingKeyCode = null;
      await enterVault();
    }
  } catch (error) {
    showError($('setup-error'), error.message);
  } finally {
    button.disabled = false;
    button.textContent = 'Create vault';
  }
}

/* ------------------------------------------------------------------ */
/* Unlock                                                             */
/* ------------------------------------------------------------------ */

let unlockMethod = 'passphrase';

function selectUnlockMethod(method) {
  unlockMethod = method;
  document.querySelectorAll('[data-unlock-method]').forEach((button) => {
    button.classList.toggle('active', button.dataset.unlockMethod === method);
  });
  const passphraseMode = method === 'passphrase';
  $('unlock-passphrase-label').classList.toggle('hidden', !passphraseMode);
  $('unlock-keycode-label').classList.toggle('hidden', passphraseMode);
  clearError($('unlock-error'));
  (passphraseMode ? $('unlock-passphrase') : $('unlock-keycode')).focus();
}

function showUnlock(session) {
  applySession(session);
  const copy = selectUnlockCopy({
    locked: Boolean(session?.locked),
    stepUpRequired: Boolean(session?.stepUpRequired),
  });
  state.reauthMode = copy.reauth;
  state.unlockCta = copy.cta;
  const badgeEl = $('unlock-eyebrow');
  badgeEl.textContent = copy.badge;
  badgeEl.classList.toggle('is-danger', copy.badgeTone === 'danger');
  badgeEl.classList.toggle('is-warn', copy.badgeTone === 'warn');
  $('unlock-title').textContent = copy.title;
  if ($('unlock-subtitle')) $('unlock-subtitle').textContent = copy.subtitle;
  $('unlock-reauth-note').classList.toggle('hidden', !copy.reauth);
  const methods = state.methods.length > 0 ? state.methods : ['passphrase'];
  document.querySelectorAll('[data-unlock-method]').forEach((button) => {
    button.classList.toggle('hidden', !methods.includes(button.dataset.unlockMethod));
  });
  $('unlock-methods').classList.toggle('hidden', methods.length < 2);
  const preferred = methods.includes('passphrase') ? 'passphrase' : methods[0];
  selectUnlockMethod(preferred);
  $('unlock-passphrase').value = '';
  $('unlock-keycode').value = '';
  resetPasswordToggle('unlock-keycode');
  $('unlock-submit').disabled = false;
  $('unlock-submit').textContent = copy.cta;
  showScreen('unlock-screen');
}

async function submitUnlock(event) {
  event.preventDefault();
  clearError($('unlock-error'));
  const credential =
    unlockMethod === 'passphrase' ? $('unlock-passphrase').value : $('unlock-keycode').value;
  if (!credential) {
    showError($('unlock-error'), 'Enter your credential to unlock.');
    return;
  }

  const button = $('unlock-submit');
  button.disabled = true;
  button.textContent = state.reauthMode ? 'Verifying…' : 'Unlocking…';
  let rateLimited = false;
  try {
    const result = await api(state.reauthMode ? '/api/step-up' : '/api/unlock', {
      method: 'POST',
      body: {
        method: unlockMethod,
        credential,
        ...(state.reauthMode ? { purpose: 'manage' } : {}),
      },
    });
    state.locked = false;
    if (typeof result.uiIdleMs === 'number') state.lockTimeoutMs = result.uiIdleMs;
    $('unlock-passphrase').value = '';
    $('unlock-keycode').value = '';
    await enterVault();
  } catch (error) {
    showError($('unlock-error'), error.message);
    rateLimited = error.status === 429;
  } finally {
    button.disabled = false;
    button.textContent = rateLimited ? 'Too many attempts' : state.unlockCta;
    if (rateLimited) {
      setTimeout(() => {
        if (button.textContent === 'Too many attempts') button.textContent = state.unlockCta;
      }, 4000);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Vault rendering                                                     */
/* ------------------------------------------------------------------ */

function applyVaultPayload(data) {
  state.projects = Array.isArray(data.projects) ? data.projects : [];
  state.secrets = Array.isArray(data.secrets) ? data.secrets : [];
  if (Array.isArray(data.agents)) state.agents = data.agents;
  if (Array.isArray(data.methods)) state.methods = data.methods;
  state.posture = data.posture ?? null;
  if (typeof data.uiIdleMs === 'number') state.lockTimeoutMs = data.uiIdleMs;
  if (
    state.selectedProjectId !== 'global' &&
    !state.projects.some((project) => project.id === state.selectedProjectId)
  ) {
    state.selectedProjectId = 'global';
  }
  if (
    state.inspectedSecretId &&
    !state.secrets.some((secret) => secret.id === state.inspectedSecretId)
  ) {
    state.inspectedSecretId = null;
  }
}

async function enterVault() {
  const data = await api('/api/vault');
  applyVaultPayload(data);
  state.locked = false;
  renderVault();
  showScreen('vault-screen');
  void refreshAudit();
}

async function refreshVault() {
  try {
    const data = await api('/api/vault');
    applyVaultPayload(data);
    renderVault();
    void refreshAudit();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      toast(error.message);
    }
  }
}

async function refreshAudit() {
  if (state.locked) {
    state.auditEvents = [];
    renderAudit();
    return;
  }
  try {
    const data = await api('/api/audit?limit=25');
    state.auditEvents = Array.isArray(data.events) ? data.events : [];
    renderAudit();
  } catch (error) {
    if (
      error?.status === 401 &&
      (error.code === 'STEP_UP_REQUIRED' ||
        error.code === 'LOCKED' ||
        error.code === 'SESSION_REQUIRED')
    ) {
      // Clear the Right Pane audit feed cleanly without triggering a full session-loss reset.
      state.auditEvents = [];
      renderAudit();
      return;
    }
    // Non-fatal telemetry failure: keep existing UI intact.
  }
}

function selectedProject() {
  if (state.selectedProjectId === 'global') return null;
  return state.projects.find((project) => project.id === state.selectedProjectId) || null;
}

function renderVault() {
  renderSidebar();
  renderHeader();
  renderSecrets();
  renderInspector();
  renderAgents();
  renderSetupHarnessConnect();
  setActiveTab(state.activeTab);
}

function renderSidebar() {
  const { pendingProjectIds } = summarizePendingSecrets(state.secrets, state.selectedProjectId);
  const globalCount = state.secrets.filter((secret) => secret.projectId === null).length;
  $('global-count').textContent = String(globalCount);
  $('scope-global').classList.toggle('active', state.selectedProjectId === 'global');

  const activeAgents = state.agents.filter((agent) => agentStatus(agent) === 'active').length;
  const activeCountEl = $('active-agents-count');
  if (activeCountEl) activeCountEl.textContent = `${activeAgents} active`;

  const methodsList = $('active-methods-list');
  if (methodsList) {
    methodsList.replaceChildren();
    const methods = state.methods.length > 0 ? state.methods : ['passphrase'];
    for (const method of methods) {
      const chip = document.createElement('span');
      chip.className = 'method-chip';
      chip.textContent = method === 'keycode' ? 'Key code' : 'Passphrase';
      methodsList.appendChild(chip);
    }
  }

  const list = $('project-list');
  list.replaceChildren();
  for (const project of state.projects) {
    const count = state.secrets.filter((secret) => secret.projectId === project.id).length;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'scope-item project-item';
    button.dataset.projectId = project.id;
    button.classList.toggle('active', state.selectedProjectId === project.id);

    const symbol = document.createElement('span');
    symbol.className = 'scope-symbol';
    symbol.setAttribute('aria-hidden', 'true');
    symbol.textContent = '▤';

    const name = document.createElement('span');
    name.className = 'scope-name';
    name.textContent = project.name;

    button.append(symbol, name);

    if (pendingProjectIds.has(project.id)) {
      const pendingDot = document.createElement('span');
      pendingDot.className = 'scope-pending-dot';
      pendingDot.setAttribute('aria-hidden', 'true');
      button.appendChild(pendingDot);
    }

    const badge = document.createElement('span');
    badge.className = 'count';
    badge.textContent = String(count);

    button.appendChild(badge);
    list.appendChild(button);
  }
}

function renderHeader() {
  const project = selectedProject();
  const isGlobal = !project;
  const crossScopePending = state.queueFilter === 'pending';
  const { totalPending } = summarizePendingSecrets(state.secrets, state.selectedProjectId);

  updateTopbarScopePill();
  if (crossScopePending) {
    $('vault-eyebrow').textContent = 'Cross-scope queue';
    $('vault-title').textContent = 'All pending (Needs Secret)';
    $('vault-subtitle').textContent =
      totalPending === 1
        ? '1 scaffolded secret awaiting a value across all scopes.'
        : `${totalPending} scaffolded secrets awaiting a value across all scopes.`;
    $('rename-project').classList.add('hidden');
    $('delete-project').classList.add('hidden');
    return;
  }

  $('vault-eyebrow').textContent = isGlobal ? 'Global scope' : 'Project';
  $('vault-title').textContent = isGlobal ? 'Global' : project.name;
  $('rename-project').classList.toggle('hidden', isGlobal);
  $('delete-project').classList.toggle('hidden', isGlobal);

  const globalCount = state.secrets.filter((secret) => secret.projectId === null).length;
  if (isGlobal) {
    $('vault-subtitle').textContent =
      globalCount === 1
        ? '1 secret, available to every project.'
        : `${globalCount} secrets, available to every project.`;
  } else {
    const projectCount = state.secrets.filter(
      (secret) => secret.projectId === project.id,
    ).length;
    $('vault-subtitle').textContent = `${projectCount} project secret${
      projectCount === 1 ? '' : 's'
    } · ${globalCount} global available`;
  }
}

function scopeNameForSecret(secret) {
  if (!secret?.projectId) return 'Global';
  return state.projects.find((project) => project.id === secret.projectId)?.name || 'Project';
}

function renderSecrets() {
  const list = $('secret-list');
  list.replaceChildren();
  const project = selectedProject();
  const visible = filterSecretsByQueue(state.secrets, {
    selectedProjectId: state.selectedProjectId,
    queueFilter: state.queueFilter,
    query: state.search,
    projects: state.projects,
  });
  const countEl = $('secret-visible-count');
  if (countEl) countEl.textContent = `${visible.length} shown`;

  if (visible.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    const title = document.createElement('h2');
    const text = document.createElement('p');
    text.className = 'muted';
    const button = document.createElement('button');
    button.type = 'button';

    if (state.search.trim()) {
      title.textContent = `No secrets match “${state.search.trim()}”`;
      text.textContent = 'Clear the filter to see every secret in this view.';
      button.className = 'button primary';
      button.dataset.action = 'clear-search';
      button.textContent = 'Clear filter';
    } else if (state.queueFilter === 'pending') {
      title.textContent = 'No secrets currently need values';
      text.textContent =
        'All scaffolded requests have been promoted to Ready across every scope.';
      button.className = 'button secondary';
      button.dataset.action = 'show-all';
      button.textContent = 'Show all in scope';
    } else if (state.queueFilter === 'ready') {
      title.textContent = project
        ? `No ready secrets in ${project.name}`
        : 'No ready global secrets yet';
      text.textContent = 'Check Needs Secret for pending requests or create a new secret.';
      button.className = 'button secondary';
      button.dataset.action = 'show-all';
      button.textContent = 'Show all in scope';
    } else {
      title.textContent = project ? `No secrets in ${project.name}` : 'No global secrets yet';
      text.textContent = project
        ? 'Create a secret here, or switch to Global to add one available everywhere.'
        : 'Global secrets are available from every project and to MCP agents.';
      button.className = 'button primary';
      button.dataset.action = 'new';
      button.textContent = '+ New secret';
    }

    empty.append(title, text, button);
    list.appendChild(empty);
    return;
  }

  for (const secret of visible) {
    list.appendChild(renderSecretRow(secret, project));
  }
}

function renderSecretRow(secret, project) {
  const row = document.createElement('article');
  const pending = isPendingSecret(secret);
  const selected = secret.id === state.inspectedSecretId;
  row.className = [
    'secret-row',
    pending ? 'is-pending' : '',
    selected ? 'is-selected' : '',
  ]
    .filter(Boolean)
    .join(' ');
  row.dataset.secretId = secret.id;
  row.setAttribute('aria-selected', String(selected));

  const main = document.createElement('div');
  main.className = 'secret-main';

  const nameLine = document.createElement('div');
  nameLine.className = 'secret-name-line';
  const name = document.createElement('span');
  name.className = 'secret-name';
  name.textContent = secret.name;
  nameLine.appendChild(name);

  if (pending) {
    const pendingBadge = document.createElement('span');
    pendingBadge.className = 'badge badge-pending';
    pendingBadge.textContent = 'Needs Secret';
    nameLine.appendChild(pendingBadge);
  }

  if (state.queueFilter === 'pending' || (project && secret.projectId === null)) {
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = scopeNameForSecret(secret);
    nameLine.appendChild(badge);
  }

  const allowedCount = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins.length : 0;
  const originLabel = allowedCount
    ? `${allowedCount} allowed destination${allowedCount === 1 ? '' : 's'}`
    : 'no allowed destinations';
  const meta = document.createElement('div');
  meta.className = 'secret-meta';
  if (pending) {
    const parts = ['Scaffolded · awaiting value', originLabel];
    if (secret.requestedBy) parts.push(`Requested by ${secret.requestedBy}`);
    meta.textContent = parts.join(' · ');
  } else {
    meta.textContent = `Updated ${formatDate(secret.updatedAt)} · ${originLabel} · ${formatUsedLabel(
      secret.lastUsedAt,
    )}`;
  }

  main.append(nameLine, meta);
  if (pending && secret.requestNote) {
    const note = document.createElement('div');
    note.className = 'secret-request-note';
    note.textContent = secret.requestNote;
    main.appendChild(note);
  }

  const actions = document.createElement('div');
  actions.className = 'secret-actions';
  const buttons = pending
    ? [
        ['add-value', 'Add Secret', 'primary'],
        ['edit', 'Edit', 'ghost'],
        ['delete', 'Delete', 'danger ghost'],
      ]
    : [
        ['reveal', 'Reveal', 'secondary'],
        ['edit', 'Edit', 'ghost'],
        ['delete', 'Delete', 'danger ghost'],
      ];
  for (const [action, label, variant] of buttons) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `button mini ${variant}`;
    button.dataset.action = action;
    button.dataset.id = secret.id;
    button.textContent = label;
    button.setAttribute('aria-label', `${label} ${secret.name}`);
    actions.appendChild(button);
  }

  row.append(main, actions);
  return row;
}

/* ------------------------------------------------------------------ */
/* Right Pane Live Inspector                                           */
/* ------------------------------------------------------------------ */

function renderInspector() {
  renderInspectorPosture();
  renderInspectorSecret();
  renderAudit();
}

function renderInspectorPosture() {
  const posture = state.posture;
  const schemaVersion = posture?.schemaVersion ?? 2;
  const cipher = posture?.cipher ?? 'AES-256-GCM';
  const macAlg = posture?.metaMac ?? 'HMAC-SHA256';
  const macBadge = $('posture-mac-badge');
  if (macBadge) {
    macBadge.textContent = state.locked
      ? `v${schemaVersion} · Locked`
      : `v${schemaVersion} · metaMac Verified`;
    macBadge.classList.toggle('badge-verified', !state.locked);
  }
  if ($('posture-cipher')) $('posture-cipher').textContent = cipher;
  if ($('posture-mac')) $('posture-mac').textContent = macAlg;
  if ($('posture-key')) {
    $('posture-key').textContent = state.locked ? 'Wiped' : 'Daemon RAM only';
  }
  if ($('posture-stepup')) {
    $('posture-stepup').textContent = formatTimeout(state.lockTimeoutMs);
  }
}

function renderInspectorSecret() {
  const body = $('inspector-secret-body');
  const heading = $('inspector-secret-heading');
  if (!body || !heading) return;
  body.replaceChildren();
  heading.textContent = 'Origin Allowlist';

  const secret = state.inspectedSecretId
    ? state.secrets.find((item) => item.id === state.inspectedSecretId) || null
    : null;

  if (!secret) {
    const intro = document.createElement('p');
    intro.className = 'hint';
    intro.textContent =
      'Select any secret row above to inspect its exact allowed destination origins, or open Set-up to connect an AI coding harness.';

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'button secondary wide';
    btn.textContent = 'Open Harness Connect (Set-up)';
    btn.addEventListener('click', () => setActiveTab('setup'));

    body.append(intro, btn);
    return;
  }

  const pending = isPendingSecret(secret);
  const titleRow = document.createElement('div');
  titleRow.className = 'inspector-title-row';
  const name = document.createElement('span');
  name.className = 'inspector-secret-name';
  name.textContent = secret.name;

  const badgeCluster = document.createElement('div');
  badgeCluster.className = 'status-strip-left';
  if (pending) {
    const pendingBadge = document.createElement('span');
    pendingBadge.className = 'badge badge-pending';
    pendingBadge.textContent = 'Needs Secret';
    badgeCluster.appendChild(pendingBadge);
  }

  const scopeBadge = document.createElement('span');
  scopeBadge.className = 'badge';
  scopeBadge.textContent = scopeNameForSecret(secret);
  badgeCluster.appendChild(scopeBadge);
  titleRow.append(name, badgeCluster);

  const meta = document.createElement('p');
  meta.className = 'hint';
  meta.textContent = pending
    ? secret.requestedBy
      ? `Scaffolded · awaiting value · Requested by ${secret.requestedBy}`
      : 'Scaffolded · awaiting value'
    : `Updated ${formatDate(secret.updatedAt)} · ${formatUsedLabel(secret.lastUsedAt)}`;

  body.append(titleRow, meta);
  if (pending && secret.requestNote) {
    const noteEl = document.createElement('p');
    noteEl.className = 'secret-request-note';
    noteEl.textContent = secret.requestNote;
    body.appendChild(noteEl);
  }

  const origins = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [];
  if (origins.length === 0) {
    const warn = document.createElement('p');
    warn.className = 'warning';
    warn.textContent =
      'No origins allowlisted. Outbound MCP requests using this secret are blocked until you add an exact https origin.';
    body.appendChild(warn);
  } else {
    const list = document.createElement('ul');
    list.className = 'origin-chip-list';
    for (const origin of origins) {
      const item = document.createElement('li');
      item.className = 'origin-chip';
      item.textContent = origin;
      list.appendChild(item);
    }
    body.appendChild(list);
  }

  if (pending) {
    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.className = 'button primary wide';
    addBtn.textContent = 'Add Secret';
    addBtn.addEventListener('click', () => openSecretDialog('add-value', secret));
    body.appendChild(addBtn);
  }

  const editBtn = document.createElement('button');
  editBtn.type = 'button';
  editBtn.className = 'button secondary wide';
  editBtn.textContent = 'Edit origins';
  editBtn.addEventListener('click', () => openSecretDialog('edit', secret));
  body.appendChild(editBtn);
}

function renderAudit() {
  const list = $('inspector-audit-list');
  if (!list) return;
  list.replaceChildren();

  if (state.auditEvents.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state compact';
    const text = document.createElement('p');
    text.className = 'hint';
    text.textContent = 'No recent audit events available.';
    empty.appendChild(text);
    list.appendChild(empty);
    return;
  }

  for (const entry of state.auditEvents) {
    const formatted = formatAuditEvent(entry);
    const item = document.createElement('div');
    item.className = `audit-item tone-${formatted.tone}`;

    const dot = document.createElement('span');
    dot.className = 'audit-dot';
    dot.setAttribute('aria-hidden', 'true');

    const content = document.createElement('div');
    const head = document.createElement('div');
    head.className = 'audit-head';
    const label = document.createElement('span');
    label.className = 'audit-label';
    label.textContent = formatted.label;
    const time = document.createElement('span');
    time.className = 'audit-time';
    time.textContent = formatLastUsed(entry.ts);
    head.append(label, time);
    content.appendChild(head);

    if (formatted.detail) {
      const detail = document.createElement('div');
      detail.className = 'audit-detail';
      detail.textContent = formatted.detail;
      content.appendChild(detail);
    }

    item.append(dot, content);
    list.appendChild(item);
  }
}

/* ------------------------------------------------------------------ */
/* Secret actions                                                      */
/* ------------------------------------------------------------------ */

function populateProjectSelect(selectedValue) {
  const select = $('secret-project');
  select.replaceChildren();
  const globalOption = document.createElement('option');
  globalOption.value = '';
  globalOption.textContent = 'Global — available to every project';
  select.appendChild(globalOption);
  for (const project of state.projects) {
    const option = document.createElement('option');
    option.value = project.id;
    option.textContent = project.name;
    select.appendChild(option);
  }
  select.value = selectedValue && state.projects.some((p) => p.id === selectedValue) ? selectedValue : '';
}

/* ------------------------------------------------------------------ */
/* Allowed-origin presets                                              */
/* ------------------------------------------------------------------ */

function normalizeOrigin(value) {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

function populateOriginPresets() {
  const select = $('origin-preset');
  for (const group of ORIGIN_PRESETS) {
    const optgroup = document.createElement('optgroup');
    optgroup.label = group.provider;
    for (const [origin, note] of group.items) {
      const option = document.createElement('option');
      option.value = origin;
      option.textContent = `${origin.replace(/^https:\/\//, '')} — ${note}`;
      optgroup.appendChild(option);
    }
    select.appendChild(optgroup);
  }
  // Picking an option adds it straight away; the picker then resets so each
  // pick still contributes exactly one origin.
  select.addEventListener('change', addPresetOrigin);
}

function addPresetOrigin() {
  const select = $('origin-preset');
  const candidate = normalizeOrigin(select.value);
  if (!candidate) return;

  const field = $('secret-allowed-origins');
  const lines = field.value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  const present = new Set(lines.map(normalizeOrigin).filter(Boolean));

  if (!present.has(candidate)) lines.push(candidate);
  field.value = lines.join('\n');
  select.value = '';
  field.focus();
  field.scrollTop = field.scrollHeight;
}

function syncSecretValueMirror() {
  const field = $('secret-value');
  const mirror = $('secret-value-mirror');
  if (!field || !mirror) return;
  mirror.textContent = maskSecretPreview(field.value);
  mirror.scrollTop = field.scrollTop;
  mirror.scrollLeft = field.scrollLeft;
}

function resetValueMask() {
  const field = $('secret-value');
  const mirror = $('secret-value-mirror');
  field.classList.add('masked');
  if (mirror) mirror.classList.remove('hidden');
  syncSecretValueMirror();
  $('secret-value-toggle').textContent = 'Show value';
}

function resetPasswordToggle(inputId) {
  const input = $(inputId);
  if (input) input.type = 'password';
  const btn = document.querySelector(`[data-toggle-password="${inputId}"]`);
  if (btn) {
    btn.textContent = 'Show';
    btn.setAttribute('aria-pressed', 'false');
    btn.setAttribute('aria-label', 'Show key code');
  }
}

function setSecretMetaVisible(expanded) {
  state.secretDialogEditMeta = Boolean(expanded);
  $('secret-name-wrap')?.classList.toggle('hidden', !state.secretDialogEditMeta);
  $('secret-scope-origins-wrap')?.classList.toggle('hidden', !state.secretDialogEditMeta);
  const toggleBtn = $('secret-edit-meta-toggle');
  if (toggleBtn) {
    toggleBtn.setAttribute('aria-expanded', String(state.secretDialogEditMeta));
    toggleBtn.textContent = state.secretDialogEditMeta
      ? 'Hide metadata & origins'
      : 'Edit metadata & origins';
  }
}

function renderScaffoldSummary(secret) {
  const scopeName = scopeNameForSecret(secret);
  if ($('secret-dialog-scope-badge')) $('secret-dialog-scope-badge').textContent = scopeName;
  if ($('secret-scaffold-name')) $('secret-scaffold-name').textContent = secret.name;
  if ($('secret-scaffold-scope')) $('secret-scaffold-scope').textContent = scopeName;

  const noteEl = $('secret-scaffold-note');
  if (noteEl) {
    const parts = [];
    if (secret.requestedBy) parts.push(`Requested by ${secret.requestedBy}`);
    if (secret.requestNote) parts.push(secret.requestNote);
    const text = parts.join(' · ');
    noteEl.textContent = text;
    noteEl.classList.toggle('hidden', !text);
  }

  const originsEl = $('secret-scaffold-origins');
  if (originsEl) {
    originsEl.replaceChildren();
    const origins = Array.isArray(secret.allowedOrigins) ? secret.allowedOrigins : [];
    if (origins.length === 0) {
      const empty = document.createElement('li');
      empty.className = 'scaffold-origin-chip';
      empty.textContent = 'No origins pre-configured';
      originsEl.appendChild(empty);
    } else {
      for (const origin of origins) {
        const chip = document.createElement('li');
        chip.className = 'scaffold-origin-chip';
        chip.textContent = origin;
        originsEl.appendChild(chip);
      }
    }
  }
}

function openSecretDialog(mode, secret = null) {
  const addValueMode = mode === 'add-value' && Boolean(secret);
  const editMode = mode === 'edit' && Boolean(secret);
  const pendingEdit = editMode && isPendingSecret(secret);
  state.secretDialogMode = addValueMode ? 'add-value' : editMode ? 'edit' : 'create';
  state.editingSecret = addValueMode || editMode ? secret : null;

  $('secret-dialog-badges')?.classList.toggle('hidden', !addValueMode && !pendingEdit);
  $('secret-scaffold-summary')?.classList.toggle('hidden', !addValueMode);
  if (addValueMode) {
    renderScaffoldSummary(secret);
  } else if (pendingEdit && $('secret-dialog-scope-badge')) {
    $('secret-dialog-scope-badge').textContent = scopeNameForSecret(secret);
  }

  if (addValueMode) {
    $('secret-dialog-title').textContent = 'Add secret value';
    $('secret-dialog-subtitle').textContent =
      'Provide the credential value to promote this scaffold to Ready.';
  } else if (pendingEdit) {
    $('secret-dialog-title').textContent = 'Edit pending scaffold';
    $('secret-dialog-subtitle').textContent =
      'Update metadata or origins (keeps Needs Secret), or paste a value to promote it to Ready.';
  } else if (editMode) {
    $('secret-dialog-title').textContent = 'Edit secret';
    $('secret-dialog-subtitle').textContent =
      'Leave the value blank to keep it. Saved values cannot be viewed.';
  } else {
    $('secret-dialog-title').textContent = 'New secret';
    $('secret-dialog-subtitle').textContent =
      'The value is encrypted on save and cannot be retrieved later.';
  }

  $('secret-name').value = secret?.name ?? '';
  $('secret-value').value = '';
  $('secret-allowed-origins').value = Array.isArray(secret?.allowedOrigins)
    ? secret.allowedOrigins.join('\n')
    : '';
  $('secret-value').placeholder = addValueMode
    ? 'Paste the secret value'
    : pendingEdit
      ? 'Leave blank to keep pending, or paste value to mark Ready'
      : editMode
        ? 'Leave blank to keep the current value'
        : 'Paste the secret value';
  if ($('secret-value-hint')) {
    $('secret-value-hint').textContent = addValueMode
      ? 'Encrypted locally with AES-256-GCM on save · Promotes status to Ready · Value never shown again without step-up reveal.'
      : 'Revealing later requires confirming your passphrase or key code, and the value is shown only for a short countdown.';
  }

  setSecretMetaVisible(!addValueMode);
  resetValueMask();
  populateProjectSelect(
    defaultProjectForDialog(addValueMode || editMode ? 'edit' : 'create', secret?.projectId ?? null, state.selectedProjectId),
  );
  clearError($('secret-error'));
  $('origin-preset').value = '';
  $('secret-save').disabled = false;
  $('secret-save').textContent = addValueMode
    ? 'Save Secret'
    : editMode
      ? 'Save changes'
      : 'Save secret';
  $('secret-dialog').showModal();
  setTimeout(() => (addValueMode ? $('secret-value') : $('secret-name')).focus(), 30);
}

async function submitSecret(event) {
  event.preventDefault();
  clearError($('secret-error'));
  const name = $('secret-name').value.trim();
  const value = $('secret-value').value;
  const projectValue = $('secret-project').value;
  const projectId = projectValue === '' ? null : projectValue;
  const allowedOrigins = $('secret-allowed-origins').value
    .split(/\s+/)
    .map((origin) => origin.trim())
    .filter(Boolean);
  const isAddValue = state.secretDialogMode === 'add-value';

  if (!name) {
    showError($('secret-error'), 'Name is required.');
    return;
  }
  if ((isAddValue || !state.editingSecret) && !value) {
    showError($('secret-error'), 'Secret value is required.');
    return;
  }

  const button = $('secret-save');
  button.disabled = true;
  button.textContent = 'Saving…';
  try {
    if (state.editingSecret) {
      const wasPending = isPendingSecret(state.editingSecret);
      const body = { name, projectId, allowedOrigins };
      if (value.length > 0) body.value = value;
      await api(`/api/secrets/${state.editingSecret.id}/update`, { method: 'POST', body });
      toast(wasPending && value.length > 0 ? 'Secret saved and promoted to Ready.' : 'Secret updated.');
    } else {
      await api('/api/secrets', {
        method: 'POST',
        body: { name, value, projectId, allowedOrigins },
      });
      toast('Secret created and encrypted.');
    }
    $('secret-value').value = '';
    $('secret-dialog').close();
    notifyVaultChanged();
    await refreshVault();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('secret-error'), error.message);
    }
  } finally {
    button.disabled = false;
    button.textContent = isAddValue
      ? 'Save Secret'
      : state.editingSecret
        ? 'Save changes'
        : 'Save secret';
  }
}

async function deleteSecret(secret) {
  const confirmed = await askConfirm({
    title: `Delete "${secret.name}"?`,
    message: 'This permanently removes the encrypted secret. It cannot be undone.',
    confirmLabel: 'Delete secret',
  });
  if (!confirmed) return;
  try {
    await api(`/api/secrets/${secret.id}/delete`, { method: 'POST', body: {} });
    toast('Secret deleted.');
    notifyVaultChanged();
    await refreshVault();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      toast(error.message);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Reveal + step-up                                                    */
/* ------------------------------------------------------------------ */

let stepUpMethod = 'passphrase';

function selectStepUpMethod(method) {
  stepUpMethod = method;
  document.querySelectorAll('[data-stepup-method]').forEach((button) => {
    button.classList.toggle('active', button.dataset.stepupMethod === method);
  });
  const passphraseMode = method === 'passphrase';
  $('step-up-passphrase-label').classList.toggle('hidden', !passphraseMode);
  $('step-up-keycode-label').classList.toggle('hidden', passphraseMode);
  clearError($('step-up-error'));
  (passphraseMode ? $('step-up-passphrase') : $('step-up-keycode')).focus();
}

function openStepUpDialog(secret) {
  state.pendingReveal = secret;
  $('step-up-subtitle').textContent = `Confirm your credential to reveal ${secret.name}. The step-up token is single-use and expires quickly.`;
  const methods = state.methods.length > 0 ? state.methods : ['passphrase'];
  document.querySelectorAll('[data-stepup-method]').forEach((button) => {
    button.classList.toggle('hidden', !methods.includes(button.dataset.stepupMethod));
  });
  $('step-up-methods').classList.toggle('hidden', methods.length < 2);
  const preferred = methods.includes('passphrase') ? 'passphrase' : methods[0];
  $('step-up-passphrase').value = '';
  $('step-up-keycode').value = '';
  resetPasswordToggle('step-up-keycode');
  $('step-up-submit').disabled = false;
  $('step-up-submit').textContent = 'Reveal';
  clearError($('step-up-error'));
  $('step-up-dialog').showModal();
  selectStepUpMethod(preferred);
}

async function submitStepUp(event) {
  event.preventDefault();
  clearError($('step-up-error'));
  const secret = state.pendingReveal;
  if (!secret) return;
  const credential =
    stepUpMethod === 'passphrase' ? $('step-up-passphrase').value : $('step-up-keycode').value;
  if (!credential) {
    showError($('step-up-error'), 'Enter your credential to continue.');
    return;
  }

  const button = $('step-up-submit');
  button.disabled = true;
  button.textContent = 'Confirming…';
  try {
    const stepUp = await api('/api/step-up', {
      method: 'POST',
      body: { method: stepUpMethod, credential, purpose: 'reveal' },
    });
    $('step-up-passphrase').value = '';
    $('step-up-keycode').value = '';
    $('step-up-dialog').close();
    await fetchReveal(secret, stepUp.stepUpToken);
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('step-up-error'), error.message);
    }
  } finally {
    button.disabled = false;
    button.textContent = 'Reveal';
  }
}

async function fetchReveal(secret, stepUpToken) {
  try {
    const revealed = await api(`/api/secrets/${secret.id}/reveal`, {
      method: 'POST',
      body: {},
      headers: { 'X-Step-Up-Token': stepUpToken, 'Cache-Control': 'no-store' },
    });
    openRevealModal(revealed);
    notifyVaultChanged();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      toast(error.message);
    }
  }
}

function openRevealModal(revealed) {
  clearRevealState({ clearClipboard: false });
  state.reveal = {
    name: revealed.name,
    value: revealed.value,
    expiresAt: Date.now() + REVEAL_DISPLAY_MS,
  };
  const displaySeconds = Math.round(REVEAL_DISPLAY_MS / 1000);
  const stepUpSeconds = Math.round(state.revealWindowMs / 1000);
  $('reveal-name').textContent = `${revealed.name} · display clears in ${displaySeconds}s`;
  $('reveal-value').value = revealed.value;
  $('reveal-subtitle').textContent =
    `Copy it now. The display clears after ${displaySeconds}s (client timer), and the step-up authorization expires after ${stepUpSeconds}s.`;
  $('reveal-banner').classList.add('hidden');
  $('reveal-countdown').textContent = formatCountdown(REVEAL_DISPLAY_MS);
  $('reveal-countdown').classList.remove('urgent');
  $('reveal-dialog').showModal();
  startRevealTimer();
  void refreshAudit();
}

let revealTimer = null;
function startRevealTimer() {
  stopRevealTimer();
  const tick = () => {
    if (!state.reveal) return;
    const remaining = countdownRemainingMs(state.reveal.expiresAt);
    $('reveal-countdown').textContent = formatCountdown(remaining);
    $('reveal-countdown').classList.toggle('urgent', remaining <= 10000);
    if (remaining <= 0) {
      clearRevealState({ clearClipboard: true });
      const dialog = $('reveal-dialog');
      if (dialog.open) dialog.close();
    }
  };
  tick();
  revealTimer = setInterval(tick, 250);
}

function stopRevealTimer() {
  if (revealTimer) {
    clearInterval(revealTimer);
    revealTimer = null;
  }
}

function clearRevealState({ clearClipboard = true } = {}) {
  stopRevealTimer();
  const hadValue = Boolean(state.reveal?.value);
  state.reveal = null;
  $('reveal-value').value = '';
  const field = $('reveal-value');
  field.value = '';
  field.defaultValue = '';
  $('reveal-countdown').textContent = '0:00';
  if (hadValue && clearClipboard) clearClipboardBestEffort();
}

async function clearClipboardOnLockBestEffort() {
  if (!document.hasFocus()) return;
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') return;
  try {
    await navigator.clipboard.writeText('');
  } catch {
    // Best effort only during explicit lock.
  }
}

async function clearClipboardBestEffort() {
  if (!document.hasFocus()) {
    showClipboardBanner(
      'The revealed value was cleared from the page, but this tab is not focused, so the clipboard was left untouched. Copy something non-sensitive over it when you return.',
    );
    return;
  }
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
    showClipboardBanner(
      'The revealed value was cleared from the page, but this browser cannot clear the clipboard automatically. Copy something non-sensitive over it.',
    );
    return;
  }
  try {
    await navigator.clipboard.writeText('');
  } catch {
    showClipboardBanner(
      'The revealed value was cleared from the page, but the clipboard could not be overwritten automatically. Copy something non-sensitive over it.',
    );
  }
}

function showClipboardBanner(message) {
  $('clipboard-banner-text').textContent = message;
  $('clipboard-banner').classList.remove('hidden');
}

async function copyRevealedValue() {
  if (!state.reveal?.value) return;
  const ok = await copyText(state.reveal.value);
  toast(ok ? 'Secret copied.' : 'Could not access the clipboard.');
}

/* ------------------------------------------------------------------ */
/* Agents                                                             */
/* ------------------------------------------------------------------ */

async function loadAgents() {
  try {
    const data = await api('/api/agents');
    state.agents = Array.isArray(data.agents) ? data.agents : [];
    renderAgents();
    renderSidebar();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('agents-error'), error.message);
    }
  }
}

function renderAgentCards(list) {
  if (!list) return;
  list.replaceChildren();
  if (state.agents.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state compact';
    const title = document.createElement('h2');
    title.textContent = 'No agents yet';
    const text = document.createElement('p');
    text.className = 'muted';
    text.textContent =
      'Issue a token for each agent or harness. Tokens are scoped to approved projects and always include Global secrets.';
    empty.append(title, text);
    list.appendChild(empty);
    return;
  }

  for (const agent of state.agents) {
    const statusKey = agentStatus(agent);
    const card = document.createElement('article');
    card.className = `agent-card ${statusKey}`;

    const head = document.createElement('div');
    head.className = 'agent-card-head';
    const nameWrap = document.createElement('div');
    nameWrap.className = 'agent-name-wrap';
    const dot = document.createElement('span');
    dot.className = 'agent-status-dot';
    dot.setAttribute('aria-hidden', 'true');
    const name = document.createElement('span');
    name.className = 'agent-name';
    name.textContent = agent.name;
    nameWrap.append(dot, name);

    const status = document.createElement('span');
    status.className = `status-tag ${statusKey}`;
    status.textContent = agentStatusLabel(agent);
    head.append(nameWrap, status);

    const chipsRow = document.createElement('div');
    chipsRow.className = 'agent-chips-row';
    const tokenChip = document.createElement('span');
    tokenChip.className = 'agent-token-chip';
    tokenChip.textContent = `${tokenIdPrefix(agent.tokenId)}…`;
    chipsRow.appendChild(tokenChip);

    const globalChip = document.createElement('span');
    globalChip.className = 'agent-project-chip';
    globalChip.textContent = 'Global';
    chipsRow.appendChild(globalChip);

    const projectNames = (agent.projects || [])
      .map((id) => state.projects.find((project) => project.id === id)?.name)
      .filter(Boolean);
    for (const projName of projectNames) {
      const chip = document.createElement('span');
      chip.className = 'agent-project-chip';
      chip.textContent = projName;
      chipsRow.appendChild(chip);
    }

    const usage = document.createElement('div');
    usage.className = 'agent-meta';
    usage.textContent = `Last used: ${formatLastUsed(agent.lastUsedAt)}`;

    const actions = document.createElement('div');
    actions.className = 'agent-actions';
    for (const [action, label, variant] of [
      ['update', 'Edit projects', 'ghost'],
      ['revoke', 'Revoke', 'ghost'],
      ['delete', 'Delete', 'danger ghost'],
    ]) {
      if (statusKey === 'revoked' && action === 'revoke') continue;
      const button = document.createElement('button');
      button.type = 'button';
      button.className = `button mini ${variant}`;
      button.dataset.agentAction = action;
      button.dataset.agentId = agent.id;
      button.textContent = label;
      actions.appendChild(button);
    }

    card.append(head, chipsRow, usage, actions);
    list.appendChild(card);
  }
}

function renderAgents() {
  clearError($('agents-error'));
  renderAgentCards($('agents-list'));
  renderAgentCards($('setup-agents-list'));
}

function openAgentDialog(mode, agent = null) {
  state.agentDialogMode = mode;
  state.agentDialogId = agent?.id ?? null;
  $('agent-dialog-title').textContent =
    mode === 'update' ? `Edit ${agent.name}` : 'Issue an agent token';
  $('agent-dialog-subtitle').textContent =
    mode === 'update'
      ? 'Change which projects this agent may read. Global secrets remain available.'
      : 'The full token is shown once. Save it before continuing.';
  $('agent-name').value = agent?.name ?? '';
  $('agent-name').disabled = mode === 'update';
  $('agent-save').textContent = mode === 'update' ? 'Save projects' : 'Issue token';
  clearError($('agent-error'));

  const options = $('agent-project-options');
  options.replaceChildren();
  if (state.projects.length === 0) {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent = 'No projects yet. This agent will read Global secrets only.';
    options.appendChild(note);
  } else {
    for (const project of state.projects) {
      const label = document.createElement('label');
      label.className = 'checkbox';
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.value = project.id;
      input.checked = Array.isArray(agent?.projects) && agent.projects.includes(project.id);
      const text = document.createElement('span');
      text.textContent = project.name;
      label.append(input, text);
      options.appendChild(label);
    }
  }

  $('agent-dialog').showModal();
  if (mode === 'create') setTimeout(() => $('agent-name').focus(), 30);
}

function selectedAgentProjects() {
  return Array.from(
    $('agent-project-options').querySelectorAll('input[type="checkbox"]:checked'),
  ).map((input) => input.value);
}

async function submitAgent(event) {
  event.preventDefault();
  clearError($('agent-error'));
  const projects = selectedAgentProjects();
  const button = $('agent-save');
  button.disabled = true;
  button.textContent = state.agentDialogMode === 'update' ? 'Saving…' : 'Issuing…';
  try {
    if (state.agentDialogMode === 'update' && state.agentDialogId) {
      await api(`/api/agents/${state.agentDialogId}/update`, {
        method: 'POST',
        body: { projects },
      });
      toast('Agent projects updated.');
      $('agent-dialog').close();
      notifyVaultChanged();
      await loadAgents();
      void refreshAudit();
    } else {
      const name = $('agent-name').value.trim();
      if (!name) {
        showError($('agent-error'), 'Agent name is required.');
        return;
      }
      const result = await api('/api/agents', { method: 'POST', body: { name, projects } });
      $('agent-dialog').close();
      notifyVaultChanged();
      await loadAgents();
      void refreshAudit();
      showAgentToken(result.token);
    }
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('agent-error'), error.message);
    }
  } finally {
    button.disabled = false;
    button.textContent = state.agentDialogMode === 'update' ? 'Save projects' : 'Issue token';
  }
}

function populateHarnessSelect() {
  const select = $('agent-token-harness');
  if (select.options.length === 0) {
    for (const harness of CONNECT_HARNESSES) {
      const option = document.createElement('option');
      option.value = harness.id;
      option.textContent = harness.label;
      select.appendChild(option);
    }
  }
}

function renderAgentConnect() {
  const harness = $('agent-token-harness').value;
  const formatField = $('agent-token-format-field');
  if (formatField) formatField.classList.toggle('hidden', harness !== 'generic');
  const format = $('agent-token-format')?.value || 'json';
  const includeToken = Boolean($('agent-token-include-flag')?.checked);
  $('agent-token-command').textContent = connectCommand(harness, state.pendingAgentToken ?? '', {
    format,
    includeToken,
  });
  $('agent-token-prompt').textContent = selfSetupPrompt(harness, { format });
}

function clearAgentConnect() {
  if ($('agent-token-include-flag')) $('agent-token-include-flag').checked = false;
  $('agent-token-command').textContent = '';
  $('agent-token-prompt').textContent = '';
}

function showAgentToken(token) {
  state.pendingAgentToken = token;
  $('agent-token-value').textContent = token;
  populateHarnessSelect();
  $('agent-token-harness').value = CONNECT_HARNESSES[0].id;
  if ($('agent-token-format')) $('agent-token-format').value = 'json';
  if ($('agent-token-include-flag')) $('agent-token-include-flag').checked = false;
  renderAgentConnect();
  $('agent-token-saved').checked = false;
  $('agent-token-continue').disabled = true;
  $('agent-token-dialog').showModal();
}

async function revokeAgent(agent) {
  const confirmed = await askConfirm({
    title: `Revoke "${agent.name}"?`,
    message:
      'The token stops working for MCP calls immediately. You can issue a new token later.',
    confirmLabel: 'Revoke agent',
  });
  if (!confirmed) return;
  try {
    await api(`/api/agents/${agent.id}/revoke`, { method: 'POST', body: {} });
    toast('Agent revoked.');
    notifyVaultChanged();
    await loadAgents();
    void refreshAudit();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('agents-error'), error.message);
    }
  }
}

async function deleteAgent(agent) {
  const confirmed = await askConfirm({
    title: `Delete "${agent.name}"?`,
    message: 'This removes the agent and its token permanently. It cannot be undone.',
    confirmLabel: 'Delete agent',
  });
  if (!confirmed) return;
  try {
    await api(`/api/agents/${agent.id}/delete`, { method: 'POST', body: {} });
    toast('Agent deleted.');
    notifyVaultChanged();
    await loadAgents();
    void refreshAudit();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('agents-error'), error.message);
    }
  }
}

async function openAgentsPanel() {
  clearError($('agents-error'));
  $('agents-dialog').showModal();
  await loadAgents();
}

/* ------------------------------------------------------------------ */
/* Credential rotation                                                */
/* ------------------------------------------------------------------ */

function configuredRotationMethods() {
  const valid = ['passphrase', 'keycode'];
  const configured = Array.isArray(state.methods)
    ? state.methods.filter((method) => valid.includes(method))
    : [];
  return configured.length > 0 ? configured : ['passphrase'];
}

/** The untouched slot that needs an explicit action during master-key rotation. */
function rotateSecondaryMethod() {
  if (state.rotateCurrentMethod !== state.rotateNextMethod) return null;
  const other = state.rotateCurrentMethod === 'passphrase' ? 'keycode' : 'passphrase';
  return configuredRotationMethods().includes(other) ? other : null;
}

function renderRotateSecondaryPassphrase() {
  const needsPassphrase =
    state.rotateSecondaryAction === 'rewrap' && rotateSecondaryMethod() === 'passphrase';
  $('rotate-secondary-passphrase-label').classList.toggle('hidden', !needsPassphrase);
}

function renderRotateSecondary() {
  const container = $('rotate-secondary');
  const secondaryMethod = rotateSecondaryMethod();
  const rotateMasterKey = $('rotate-master-key').checked;
  if (!secondaryMethod || !rotateMasterKey) {
    container.classList.add('hidden');
    $('rotate-secondary-passphrase-label').classList.add('hidden');
    return;
  }

  container.classList.remove('hidden');
  const options =
    secondaryMethod === 'keycode'
      ? [
          ['regenerateRecovery', 'Generate a new recovery key code (recommended)'],
          ['drop', 'Remove the recovery key code'],
        ]
      : [
          ['rewrap', 'Keep it with the current passphrase'],
          ['drop', 'Remove the passphrase slot'],
        ];
  if (!options.some(([value]) => value === state.rotateSecondaryAction)) {
    state.rotateSecondaryAction = options[0][0];
  }

  $('rotate-secondary-heading').textContent =
    secondaryMethod === 'keycode' ? 'Recovery key code' : 'Other passphrase';

  const list = $('rotate-secondary-options');
  list.replaceChildren();
  for (const [value, labelText] of options) {
    const label = document.createElement('label');
    label.className = 'checkbox';
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'rotate-secondary-action';
    input.value = value;
    input.checked = value === state.rotateSecondaryAction;
    input.addEventListener('change', () => {
      state.rotateSecondaryAction = value;
      renderRotateSecondaryPassphrase();
    });
    const text = document.createElement('span');
    text.textContent = labelText;
    label.append(input, text);
    list.appendChild(label);
  }
  renderRotateSecondaryPassphrase();
}

function selectRotateCurrentMethod(method) {
  if (!configuredRotationMethods().includes(method)) return;
  state.rotateCurrentMethod = method;
  document.querySelectorAll('[data-rotate-current]').forEach((button) => {
    button.classList.toggle('active', button.dataset.rotateCurrent === method);
  });
  $('rotate-current-passphrase-label').classList.toggle('hidden', method !== 'passphrase');
  $('rotate-current-keycode-label').classList.toggle('hidden', method !== 'keycode');
  clearError($('rotate-error'));
  renderRotateSecondary();
  $(method === 'passphrase' ? 'rotate-current-passphrase' : 'rotate-current-keycode').focus();
}

function selectRotateNextMethod(method) {
  state.rotateNextMethod = method;
  document.querySelectorAll('[data-rotate-next]').forEach((button) => {
    button.classList.toggle('active', button.dataset.rotateNext === method);
  });
  $('rotate-passphrase-fields').classList.toggle('hidden', method !== 'passphrase');
  $('rotate-keycode-info').classList.toggle('hidden', method !== 'keycode');
  clearError($('rotate-error'));
  renderRotateSecondary();
}

function openRotateDialog() {
  const methods = configuredRotationMethods();
  state.rotateCurrentMethod = methods.includes('passphrase') ? 'passphrase' : methods[0];
  state.rotateNextMethod = 'passphrase';
  state.rotateSecondaryAction = 'regenerateRecovery';

  $('rotate-form').reset();
  $('rotate-master-key').checked = true;
  $('rotate-current-passphrase').value = '';
  $('rotate-current-keycode').value = '';
  resetPasswordToggle('rotate-current-keycode');
  $('rotate-new-passphrase').value = '';
  $('rotate-confirm-passphrase').value = '';
  $('rotate-secondary-passphrase').value = '';
  $('rotate-save').disabled = false;
  $('rotate-save').textContent = 'Change credential';
  clearError($('rotate-error'));

  document.querySelectorAll('[data-rotate-current]').forEach((button) => {
    const configured = methods.includes(button.dataset.rotateCurrent);
    button.classList.toggle('hidden', !configured);
    button.classList.toggle(
      'active',
      button.dataset.rotateCurrent === state.rotateCurrentMethod,
    );
  });
  $('rotate-current-methods').classList.toggle('hidden', methods.length < 2);
  document.querySelectorAll('[data-rotate-next]').forEach((button) => {
    button.classList.toggle('active', button.dataset.rotateNext === state.rotateNextMethod);
  });
  $('rotate-current-passphrase-label').classList.toggle(
    'hidden',
    state.rotateCurrentMethod !== 'passphrase',
  );
  $('rotate-current-keycode-label').classList.toggle(
    'hidden',
    state.rotateCurrentMethod !== 'keycode',
  );
  $('rotate-passphrase-fields').classList.remove('hidden');
  $('rotate-keycode-info').classList.add('hidden');
  renderRotateSecondary();

  $('rotate-dialog').showModal();
  setTimeout(
    () =>
      $(
        state.rotateCurrentMethod === 'passphrase'
          ? 'rotate-current-passphrase'
          : 'rotate-current-keycode',
      ).focus(),
    30,
  );
}

function showRotationKeyCode(keyCode) {
  state.pendingRotationKeyCode = keyCode;
  $('rotate-keycode-value').textContent = keyCode;
  $('rotate-keycode-saved').checked = false;
  $('rotate-keycode-continue').disabled = true;
  $('rotate-keycode-dialog').showModal();
}

function clearRotationKeyCode() {
  state.pendingRotationKeyCode = null;
  $('rotate-keycode-value').textContent = '';
}

async function submitRotate(event) {
  event.preventDefault();
  clearError($('rotate-error'));

  const currentMethod = state.rotateCurrentMethod;
  const currentCredential =
    currentMethod === 'passphrase'
      ? $('rotate-current-passphrase').value
      : $('rotate-current-keycode').value;
  if (!currentCredential) {
    showError($('rotate-error'), 'Enter your current credential.');
    return;
  }

  const nextMethod = state.rotateNextMethod;
  const body = {
    current: { method: currentMethod, credential: currentCredential },
    next: { method: nextMethod },
    rotateMasterKey: $('rotate-master-key').checked,
  };

  if (nextMethod === 'passphrase') {
    const passphrase = $('rotate-new-passphrase').value;
    const confirmation = $('rotate-confirm-passphrase').value;
    if (passphrase.length < 12) {
      showError($('rotate-error'), 'New passphrase must be at least 12 characters.');
      return;
    }
    if (passphrase !== confirmation) {
      showError($('rotate-error'), 'New passphrases do not match.');
      return;
    }
    body.next.passphrase = passphrase;
  }

  const secondaryMethod = rotateSecondaryMethod();
  if (body.rotateMasterKey && secondaryMethod) {
    if (state.rotateSecondaryAction === 'rewrap') {
      const credential = $('rotate-secondary-passphrase').value;
      if (!credential) {
        showError($('rotate-error'), 'Enter the current secondary passphrase.');
        return;
      }
      body.secondary = { action: 'rewrap', method: secondaryMethod, credential };
    } else {
      body.secondary = { action: state.rotateSecondaryAction };
    }
  }

  const button = $('rotate-save');
  button.disabled = true;
  button.textContent = 'Changing…';
  try {
    const result = await api('/api/rotate', { method: 'POST', body });
    if (Array.isArray(result.methods)) state.methods = result.methods;
    $('rotate-dialog').close();
    renderSidebar();
    notifyVaultChanged();
    void refreshAudit();
    if (result.keyCode) {
      showRotationKeyCode(result.keyCode);
    } else if (result.secondaryDropped) {
      toast('Credential changed. The recovery key code was removed.');
    } else {
      toast('Credential changed.');
    }
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      showError($('rotate-error'), error.message);
    }
  } finally {
    button.disabled = false;
    button.textContent = 'Change credential';
  }
}

/* ------------------------------------------------------------------ */
/* Theme                                                              */
/* ------------------------------------------------------------------ */

function systemTheme() {
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light';
}

function storedTheme() {
  try {
    const value = localStorage.getItem(THEME_KEY);
    return value === 'dark' || value === 'light' ? value : null;
  } catch {
    return null;
  }
}

function applyTheme(theme) {
  if (theme === 'dark' || theme === 'light') {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
  const effective = theme ?? systemTheme();
  $('theme-toggle-label').textContent = effective === 'dark' ? 'Light' : 'Dark';
  $('theme-toggle').setAttribute(
    'aria-label',
    effective === 'dark' ? 'Switch to light mode' : 'Switch to dark mode',
  );
}

function toggleTheme() {
  const next = (storedTheme() ?? systemTheme()) === 'dark' ? 'light' : 'dark';
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // Private mode can reject storage; the theme still applies for this tab.
  }
  applyTheme(next);
}

/* ------------------------------------------------------------------ */
/* Cross-tab sync                                                     */
/* ------------------------------------------------------------------ */

const vaultChannel =
  typeof BroadcastChannel === 'function' ? new BroadcastChannel('secrets-vault') : null;

function notifyVaultChanged() {
  vaultChannel?.postMessage({ type: 'vault-changed', at: Date.now() });
}

function notifyVaultLocked(scope = 'vault') {
  vaultChannel?.postMessage({ type: 'locked', scope, at: Date.now() });
}

async function onVaultMessage(event) {
  const payload = event?.data;
  if (payload?.type === 'locked') {
    const scope = payload.scope === 'session' ? 'session' : 'vault';
    clearSensitiveState({ clearClipboard: true });
    showUnlock({
      exists: state.exists,
      locked: scope === 'vault',
      stepUpRequired: true,
      methods: state.methods,
      uiIdleMs: state.lockTimeoutMs,
      revealWindowMs: state.revealWindowMs,
    });
    toast(scope === 'session' ? 'UI locked in another tab.' : 'Vault locked in another tab.');
    const session = await api('/api/session').catch(() => null);
    if (session) {
      applySession(session);
      if (session.locked || session.stepUpRequired) showUnlock(session);
    }
    return;
  }
  if (state.currentScreen === 'vault-screen' && !state.locked) refreshVault();
  if ($('agents-dialog').open) loadAgents();
}

/* ------------------------------------------------------------------ */
/* Projects                                                            */
/* ------------------------------------------------------------------ */

function openProjectDialog(mode, project = null) {
  state.projectDialogMode = mode;
  state.projectDialogId = project?.id ?? null;
  $('project-dialog-title').textContent = mode === 'rename' ? 'Rename project' : 'New project';
  $('project-name').value = project?.name ?? '';
  $('project-save').disabled = false;
  $('project-save').textContent = mode === 'rename' ? 'Save name' : 'Create project';
  clearError($('project-error'));
  $('project-dialog').showModal();
  setTimeout(() => $('project-name').focus(), 30);
}

async function submitProject(event) {
  event.preventDefault();
  clearError($('project-error'));
  const name = $('project-name').value.trim();
  if (!name) {
    showError($('project-error'), 'Project name is required.');
    return;
  }

  const button = $('project-save');
  button.disabled = true;
  button.textContent = 'Saving…';
  try {
    if (state.projectDialogMode === 'rename' && state.projectDialogId) {
      await api(`/api/projects/${state.projectDialogId}/rename`, {
        method: 'POST',
        body: { name },
      });
      toast('Project renamed.');
    } else {
      const result = await api('/api/projects', { method: 'POST', body: { name } });
      if (result.project?.id) state.selectedProjectId = result.project.id;
      toast('Project created.');
    }
    $('project-dialog').close();
    notifyVaultChanged();
    await refreshVault();
  } catch (error) {
    showError($('project-error'), error.message);
  } finally {
    button.disabled = false;
    button.textContent = state.projectDialogMode === 'rename' ? 'Save name' : 'Create project';
  }
}

async function deleteProject(project) {
  const projectSecrets = state.secrets.filter((secret) => secret.projectId === project.id);
  const pendingCount = projectSecrets.filter((secret) => isPendingSecret(secret)).length;
  const readyCount = projectSecrets.length - pendingCount;
  const confirmed = await askConfirm({
    title: `Delete project "${project.name}"?`,
    message: buildDeleteProjectMessage(project.name, { readyCount, pendingCount }),
    confirmLabel: 'Delete project',
  });
  if (!confirmed) return;
  try {
    let result;
    try {
      result = await api(`/api/projects/${project.id}/delete`, {
        method: 'POST',
        body: {},
      });
    } catch (error) {
      if (error.code !== 'PROJECT_DELETE_COLLISION') throw error;
      const rename = await askConfirm({
        title: 'Global name clash',
        message: `These secrets already exist in Global: ${error.collisions.join(
          ', ',
        )}. Rename the project's copies automatically (for example NAME_${project.name}) and delete the project?`,
        confirmLabel: 'Rename and delete',
      });
      if (!rename) return;
      result = await api(`/api/projects/${project.id}/delete`, {
        method: 'POST',
        body: { onCollision: 'rename' },
      });
    }
    state.selectedProjectId = 'global';
    const notes = [];
    if (result.movedSecrets > 0) {
      notes.push(
        `${result.movedSecrets} secret${result.movedSecrets === 1 ? '' : 's'} moved to Global`,
      );
    }
    if (result.renamed > 0) {
      notes.push(`${result.renamed} renamed to avoid a name clash`);
    }
    if (result.deletedPending > 0) {
      notes.push(
        `${result.deletedPending} pending scaffold${result.deletedPending === 1 ? '' : 's'} deleted`,
      );
    }
    toast(notes.length > 0 ? `Project deleted; ${notes.join('; ')}.` : 'Project deleted.');
    notifyVaultChanged();
    await refreshVault();
  } catch (error) {
    if (isSessionLoss(error)) {
      await handleSessionLoss();
    } else {
      toast(error.message);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Confirm dialog                                                      */
/* ------------------------------------------------------------------ */

function askConfirm({ title, message, confirmLabel }) {
  const dialog = $('confirm-dialog');
  $('confirm-title').textContent = title;
  $('confirm-message').textContent = message;
  $('confirm-yes').textContent = confirmLabel || 'Confirm';
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener(
      'close',
      () => resolve(dialog.returnValue === 'confirm'),
      { once: true },
    );
  });
}

/* ------------------------------------------------------------------ */
/* Event wiring                                                        */
/* ------------------------------------------------------------------ */

function wireEvents() {
  $('boot-retry').addEventListener('click', boot);

  document.querySelectorAll('[data-setup-method]').forEach((button) => {
    button.addEventListener('click', () => selectSetupMethod(button.dataset.setupMethod));
  });
  $('setup-form').addEventListener('submit', submitSetup);

  document.querySelectorAll('[data-unlock-method]').forEach((button) => {
    button.addEventListener('click', () => selectUnlockMethod(button.dataset.unlockMethod));
  });
  $('unlock-form').addEventListener('submit', submitUnlock);

  $('lock-ui-button').addEventListener('click', async () => {
    try {
      await api('/api/session/lock', { method: 'POST', body: {} });
    } catch {
      // Local state is dropped regardless of the request outcome.
    }
    clearSensitiveState({ clearClipboard: true });
    notifyVaultLocked('session');
    const session = await api('/api/session').catch(() => null);
    if (session) showUnlock(session);
    toast('UI locked. The vault stays unlocked for agents.');
  });

  $('lock-button').addEventListener('click', async () => {
    const confirmed = await askConfirm({
      title: 'Lock the vault?',
      message:
        'This wipes the daemon key from memory and stops every agent until you unlock again. It cannot be undone without your credential.',
      confirmLabel: 'Lock vault',
    });
    if (!confirmed) return;
    try {
      await api('/api/lock', { method: 'POST', body: {} });
    } catch {
      // Even if the request fails, drop local plaintext.
    }
    clearSensitiveState({ clearClipboard: true });
    notifyVaultLocked('vault');
    const session = await api('/api/session').catch(() => null);
    if (session) showUnlock(session);
    toast('Vault locked');
  });

  $('toggle-left-pane')?.addEventListener('click', () => togglePane('left'));
  $('toggle-right-pane')?.addEventListener('click', () => togglePane('right'));
  $('pane-backdrop')?.addEventListener('click', () => {
    state.mobileDrawer = null;
    applyPaneLayout();
  });
  document.querySelectorAll('[data-shell-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      setActiveTab(button.dataset.shellTab);
      if (isNarrowViewport() && state.mobileDrawer) {
        state.mobileDrawer = null;
        applyPaneLayout();
      }
    });
  });
  document.querySelectorAll('[data-density-mode]').forEach((button) => {
    button.addEventListener('click', () => setDensity(button.dataset.densityMode));
  });
  $('setup-harness-chips')?.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-setup-harness]');
    if (!button) return;
    state.setupHarness = button.dataset.setupHarness;
    renderSetupHarnessConnect();
  });
  $('setup-connect-copy')?.addEventListener('click', async () => {
    const text = $('setup-connect-command')?.textContent;
    if (!text) return;
    const ok = await copyText(text);
    toast(
      ok
        ? 'Command copied. It prompts with hidden input so no token is saved in shell history.'
        : 'Could not access the clipboard.',
    );
  });
  $('status-needs-secret')?.addEventListener('click', () => {
    state.queueFilter = 'pending';
    if (state.activeTab !== 'dashboard') {
      setActiveTab('dashboard');
    }
    renderVault();
  });
  document.querySelectorAll('[data-queue-filter]').forEach((button) => {
    button.addEventListener('click', () => {
      state.queueFilter = normalizeQueueFilter(button.dataset.queueFilter);
      renderVault();
    });
  });
  $('secret-edit-meta-toggle')?.addEventListener('click', () => {
    setSecretMetaVisible(!state.secretDialogEditMeta);
  });
  $('audit-refresh')?.addEventListener('click', () => {
    void refreshAudit();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && state.mobileDrawer && !anyDialogOpen()) {
      state.mobileDrawer = null;
      applyPaneLayout();
      return;
    }
    const side = shouldHandlePaneShortcut({
      key: event.key,
      targetTagName: event.target?.tagName,
      isContentEditable: Boolean(event.target?.isContentEditable),
      ctrlKey: event.ctrlKey,
      metaKey: event.metaKey,
      altKey: event.altKey,
      defaultPrevented: event.defaultPrevented,
      dialogOpen: anyDialogOpen(),
      currentScreen: state.currentScreen,
    });
    if (!side) return;
    event.preventDefault();
    togglePane(side);
  });

  if (window.matchMedia) {
    const narrowMedia = window.matchMedia('(max-width: 767px)');
    const onResize = () => {
      if (!narrowMedia.matches) state.mobileDrawer = null;
      applyPaneLayout();
    };
    if (typeof narrowMedia.addEventListener === 'function') {
      narrowMedia.addEventListener('change', onResize);
    } else if (typeof narrowMedia.addListener === 'function') {
      narrowMedia.addListener(onResize);
    }
  }

  $('theme-toggle').addEventListener('click', toggleTheme);
  if (window.matchMedia) {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => {
      if (!storedTheme()) applyTheme(null);
    };
    if (typeof media.addEventListener === 'function') media.addEventListener('change', onChange);
    else if (typeof media.addListener === 'function') media.addListener(onChange);
  }

  $('secret-search').addEventListener('input', (event) => {
    state.search = event.target.value;
    renderSecrets();
  });

  $('keycode-copy').addEventListener('click', async () => {
    if (!state.pendingKeyCode) return;
    const ok = await copyText(state.pendingKeyCode);
    toast(ok ? 'Key code copied.' : 'Could not access the clipboard.');
  });
  $('keycode-saved').addEventListener('change', (event) => {
    $('keycode-continue').disabled = !event.target.checked;
  });
  $('keycode-continue').addEventListener('click', async () => {
    try {
      await enterVault();
      state.pendingKeyCode = null;
      $('keycode-value').textContent = '';
    } catch (error) {
      toast(error.message);
      await boot();
    }
  });

  $('scope-global').addEventListener('click', () => {
    state.selectedProjectId = 'global';
    state.queueFilter = 'all';
    if (state.activeTab !== 'dashboard') state.activeTab = 'dashboard';
    if (isNarrowViewport()) {
      state.mobileDrawer = null;
      applyPaneLayout();
    }
    renderVault();
  });

  $('project-list').addEventListener('click', (event) => {
    const button = event.target.closest('[data-project-id]');
    if (!button) return;
    state.selectedProjectId = button.dataset.projectId;
    state.queueFilter = 'all';
    if (state.activeTab !== 'dashboard') state.activeTab = 'dashboard';
    if (isNarrowViewport()) {
      state.mobileDrawer = null;
      applyPaneLayout();
    }
    renderVault();
  });

  $('new-project').addEventListener('click', () => openProjectDialog('create'));
  $('rename-project').addEventListener('click', () => {
    const project = selectedProject();
    if (project) openProjectDialog('rename', project);
  });
  $('delete-project').addEventListener('click', () => {
    const project = selectedProject();
    if (project) deleteProject(project);
  });

  populateOriginPresets();
  $('new-secret').addEventListener('click', () => openSecretDialog('create'));
  $('secret-form').addEventListener('submit', submitSecret);
  $('secret-cancel').addEventListener('click', () => $('secret-dialog').close());
  $('secret-dialog').addEventListener('close', () => {
    $('secret-value').value = '';
    $('secret-allowed-origins').value = '';
    $('origin-preset').value = '';
    resetValueMask();
  });
  $('secret-value')?.addEventListener('input', syncSecretValueMirror);
  $('secret-value')?.addEventListener('scroll', syncSecretValueMirror);
  $('secret-value-toggle').addEventListener('click', () => {
    const field = $('secret-value');
    const mirror = $('secret-value-mirror');
    const masked = field.classList.toggle('masked');
    if (mirror) mirror.classList.toggle('hidden', !masked);
    syncSecretValueMirror();
    $('secret-value-toggle').textContent = masked ? 'Show value' : 'Hide value';
  });

  document.querySelectorAll('[data-toggle-password]').forEach((button) => {
    button.addEventListener('click', () => {
      const input = $(button.dataset.togglePassword);
      if (!input) return;
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      button.textContent = showing ? 'Show' : 'Hide';
      button.setAttribute('aria-pressed', String(!showing));
      button.setAttribute('aria-label', showing ? 'Show key code' : 'Hide key code');
    });
  });

  $('project-form').addEventListener('submit', submitProject);
  $('project-cancel').addEventListener('click', () => $('project-dialog').close());

  $('secret-list').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-action]');
    if (!button) {
      const row = event.target.closest('.secret-row[data-secret-id]');
      if (!row) return;
      const secretId = row.dataset.secretId;
      state.inspectedSecretId = state.inspectedSecretId === secretId ? null : secretId;
      renderSecrets();
      renderInspectorSecret();
      return;
    }
    const action = button.dataset.action;
    if (action === 'new') {
      openSecretDialog('create');
      return;
    }
    if (action === 'clear-search') {
      state.search = '';
      $('secret-search').value = '';
      renderSecrets();
      return;
    }
    if (action === 'show-all') {
      state.queueFilter = 'all';
      renderVault();
      return;
    }
    const secret = state.secrets.find((item) => item.id === button.dataset.id);
    if (!secret) return;
    if (action === 'add-value') openSecretDialog('add-value', secret);
    else if (action === 'reveal') {
      if (isPendingSecret(secret)) openSecretDialog('add-value', secret);
      else openStepUpDialog(secret);
    } else if (action === 'edit') openSecretDialog('edit', secret);
    else if (action === 'delete') deleteSecret(secret);
  });

  document.querySelectorAll('[data-stepup-method]').forEach((button) => {
    button.addEventListener('click', () => selectStepUpMethod(button.dataset.stepupMethod));
  });
  $('step-up-form').addEventListener('submit', submitStepUp);
  $('step-up-cancel').addEventListener('click', () => {
    $('step-up-dialog').close();
    state.pendingReveal = null;
  });
  $('step-up-dialog').addEventListener('close', () => {
    $('step-up-passphrase').value = '';
    $('step-up-keycode').value = '';
    resetPasswordToggle('step-up-keycode');
    state.pendingReveal = null;
  });

  $('reveal-copy').addEventListener('click', copyRevealedValue);
  $('reveal-close').addEventListener('click', () => {
    clearRevealState({ clearClipboard: true });
    $('reveal-dialog').close();
  });
  $('reveal-dialog').addEventListener('close', () => {
    clearRevealState({ clearClipboard: true });
  });
  $('clipboard-banner-dismiss').addEventListener('click', () => {
    $('clipboard-banner').classList.add('hidden');
  });

  $('change-credential').addEventListener('click', openRotateDialog);
  $('rotate-form').addEventListener('submit', submitRotate);
  $('rotate-cancel').addEventListener('click', () => $('rotate-dialog').close());
  $('rotate-master-key').addEventListener('change', renderRotateSecondary);
  document.querySelectorAll('[data-rotate-current]').forEach((button) => {
    button.addEventListener('click', () => selectRotateCurrentMethod(button.dataset.rotateCurrent));
  });
  document.querySelectorAll('[data-rotate-next]').forEach((button) => {
    button.addEventListener('click', () => selectRotateNextMethod(button.dataset.rotateNext));
  });
  $('rotate-dialog').addEventListener('close', () => {
    $('rotate-current-passphrase').value = '';
    $('rotate-current-keycode').value = '';
    resetPasswordToggle('rotate-current-keycode');
    $('rotate-new-passphrase').value = '';
    $('rotate-confirm-passphrase').value = '';
    $('rotate-secondary-passphrase').value = '';
    clearError($('rotate-error'));
  });
  $('rotate-keycode-copy').addEventListener('click', async () => {
    if (!state.pendingRotationKeyCode) return;
    const ok = await copyText(state.pendingRotationKeyCode);
    toast(ok ? 'Key code copied.' : 'Could not access the clipboard.');
  });
  $('rotate-keycode-saved').addEventListener('change', (event) => {
    $('rotate-keycode-continue').disabled = !event.target.checked;
  });
  $('rotate-keycode-continue').addEventListener('click', () => {
    $('rotate-keycode-dialog').close();
  });
  $('rotate-keycode-dialog').addEventListener('close', clearRotationKeyCode);

  $('manage-agents').addEventListener('click', openAgentsPanel);
  $('setup-issue-agent')?.addEventListener('click', () => openAgentDialog('create'));
  $('agents-close').addEventListener('click', () => $('agents-dialog').close());
  $('agents-issue').addEventListener('click', () => openAgentDialog('create'));
  $('agent-form').addEventListener('submit', submitAgent);
  $('agent-cancel').addEventListener('click', () => $('agent-dialog').close());
  const handleAgentListClick = (event) => {
    const button = event.target.closest('button[data-agent-action]');
    if (!button) return;
    const agent = state.agents.find((item) => item.id === button.dataset.agentId);
    if (!agent) return;
    const action = button.dataset.agentAction;
    if (action === 'update') openAgentDialog('update', agent);
    else if (action === 'revoke') revokeAgent(agent);
    else if (action === 'delete') deleteAgent(agent);
  };
  $('agents-list').addEventListener('click', handleAgentListClick);
  $('setup-agents-list')?.addEventListener('click', handleAgentListClick);

  $('agent-token-copy').addEventListener('click', async () => {
    if (!state.pendingAgentToken) return;
    const ok = await copyText(state.pendingAgentToken);
    toast(ok ? 'Agent token copied.' : 'Could not access the clipboard.');
  });
  $('agent-token-harness').addEventListener('change', renderAgentConnect);
  $('agent-token-format')?.addEventListener('change', renderAgentConnect);
  $('agent-token-include-flag')?.addEventListener('change', renderAgentConnect);
  $('agent-token-command-copy').addEventListener('click', async () => {
    const text = $('agent-token-command').textContent;
    if (!text) return;
    const ok = await copyText(text);
    const includesToken = Boolean($('agent-token-include-flag')?.checked);
    toast(
      ok
        ? includesToken
          ? 'Command copied. It contains the token, so clear your shell history afterwards.'
          : 'Command copied. It prompts with hidden input so no token is saved in shell history.'
        : 'Could not access the clipboard.',
    );
  });
  $('agent-token-prompt-copy').addEventListener('click', async () => {
    const text = $('agent-token-prompt').textContent;
    if (!text) return;
    const ok = await copyText(text);
    toast(ok ? 'Setup prompt copied. It does not contain the token.' : 'Could not access the clipboard.');
  });
  $('agent-token-saved').addEventListener('change', (event) => {
    $('agent-token-continue').disabled = !event.target.checked;
  });
  $('agent-token-continue').addEventListener('click', () => {
    state.pendingAgentToken = null;
    $('agent-token-value').textContent = '';
    clearAgentConnect();
    $('agent-token-dialog').close();
  });
  $('agent-token-dialog').addEventListener('close', () => {
    state.pendingAgentToken = null;
    $('agent-token-value').textContent = '';
    clearAgentConnect();
  });

  if (vaultChannel) vaultChannel.addEventListener('message', onVaultMessage);

  window.addEventListener('beforeunload', (event) => {
    if (
      (state.currentScreen === 'keycode-screen' && state.pendingKeyCode) ||
      state.pendingRotationKeyCode ||
      state.reveal
    ) {
      event.preventDefault();
      event.returnValue = '';
    }
  });

  setInterval(async () => {
    if (state.currentScreen !== 'vault-screen' || state.locked) return;
    try {
      const session = await api('/api/session');
      applySession(session);
      if (session.locked) {
        clearSensitiveState();
        showUnlock(session);
        toast('Vault locked');
      } else if (session.stepUpRequired) {
        clearSensitiveState();
        showUnlock(session);
        toast('UI session timed out; re-verify to manage.');
      }
    } catch {
      // Leave the UI alone; the next action will surface daemon failures.
    }
  }, 20000);
}

loadPaneState();
loadDensityState();
applyTheme(storedTheme());
applyDensity();
watchTopbarHeight();
wireEvents();
applyPaneLayout();
boot();
