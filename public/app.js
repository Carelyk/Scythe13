'use strict';

const tokenMeta = document.querySelector('meta[name="app-token"]');
const APP_TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';
const JOB_KEY = 'pentest-app-current-job';

const byId = (id) => document.getElementById(id);

const I18N = window.APP_I18N;
const DEFAULT_LANGUAGE = I18N ? I18N.defaultLanguage : 'en';
const LANGUAGES = I18N ? I18N.languages : ['id', 'en'];

const form = byId('scope-form');
const notice = byId('notice');
const manualList = byId('manual-list');
const findingsList = byId('findings-list');

let draftJob = null;
let currentJobId = null;
let lastPayload = null;
let renderedJobId = null;
let pollTimer = null;
let busy = false;
let busyMode = null;
let currentLanguage = readLanguage();
let noticeState = null;
let fixPrompts = null;
let ownershipChallenge = null;
let sealedAccount = null;
let schedules = [];
let scheduleNoticeState = null;
const lastDefaults = new Map();
const manualEdits = new Map();

const ACTION_BUTTON_IDS = [
  'validate-btn',
  'approve-btn',
  'stop-btn',
  'resume-btn',
  'discard-btn',
  'reset-btn',
  'schedule-create-btn',
  'schedule-tick-btn',
  'schedule-refresh-btn',
];

const TAB_NAMES = ['target', 'plan', 'results', 'schedules'];
let currentTab = 'target';

function switchTab(name) {
  if (!TAB_NAMES.includes(name)) return;
  currentTab = name;
  for (const candidate of TAB_NAMES) {
    const panel = byId(`tab-${candidate}`);
    if (panel) panel.hidden = candidate !== name;
    const button = byId(`tab-btn-${candidate}`);
    if (!button) continue;
    const active = candidate === name;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', active ? 'true' : 'false');
    button.setAttribute('tabindex', active ? '0' : '-1');
  }
  updateBreadcrumb();
}

function updateBreadcrumb() {
  const crumb = byId('topbar-breadcrumb');
  if (!crumb) return;
  const pieces = [t(`tabs.${currentTab}`)];
  const jobId = currentJobId || (draftJob ? draftJob.id : null);
  if (jobId) pieces.push(String(jobId));
  const target =
    (lastPayload && lastPayload.job && lastPayload.job.scope && lastPayload.job.scope.target) ||
    (draftJob && draftJob.plan && draftJob.plan.target) ||
    '';
  if (target) pieces.push(String(target));
  crumb.replaceChildren();
  pieces.forEach((piece, index) => {
    if (index > 0) crumb.appendChild(el('span', { class: 'crumb-sep', text: '•' }));
    const tail = index > 0 && index === pieces.length - 1;
    crumb.appendChild(el('span', { class: tail ? 'crumb-detail' : '', text: piece }));
  });
}

function setBadgeValue(id, value) {
  const node = byId(id);
  if (node) node.textContent = String(value);
}

function updateNavBadges() {
  const planTotal = draftJob && draftJob.plan && Array.isArray(draftJob.plan.checks) ? draftJob.plan.checks.length : 76;
  const findingCount = lastPayload && Array.isArray(lastPayload.findings) ? lastPayload.findings.length : 0;
  setBadgeValue('nav-badge-target', 1);
  setBadgeValue('nav-badge-plan', planTotal);
  setBadgeValue('nav-badge-results', findingCount);
  setBadgeValue('nav-badge-schedules', schedules.length);
}

function setKpiValue(id, value) {
  const node = byId(id);
  if (node) node.textContent = String(value);
}

function resetKpis() {
  for (const id of ['kpi-total', 'kpi-auto', 'kpi-findings', 'kpi-clean', 'kpi-skipped', 'kpi-manual']) {
    setKpiValue(id, 0);
  }
}

function updateKpis(payload) {
  const rows = payload && Array.isArray(payload.coverage) ? payload.coverage : [];
  const counts = { TEMUAN: 0, BERSIH: 0, 'TIDAK BISA DIUJI': 0, Belum: 0, auto: 0 };
  for (const row of rows) {
    if (row && Object.prototype.hasOwnProperty.call(counts, row.status)) counts[row.status] += 1;
    if (row && row.source === 'auto') counts.auto += 1;
  }
  setKpiValue('kpi-total', rows.length);
  setKpiValue('kpi-auto', counts.auto);
  setKpiValue('kpi-findings', counts.TEMUAN);
  setKpiValue('kpi-clean', counts.BERSIH);
  setKpiValue('kpi-skipped', counts['TIDAK BISA DIUJI']);
  setKpiValue('kpi-manual', counts.Belum);
}

function jobDurationSeconds(job) {
  if (!job || !job.startedAt) return null;
  const start = Date.parse(job.startedAt);
  if (!Number.isFinite(start)) return null;
  const end = job.finishedAt ? Date.parse(job.finishedAt) : Date.now();
  if (!Number.isFinite(end)) return null;
  return Math.max(0, (end - start) / 1000);
}

function updateSidebarStatus(payload) {
  const stateNode = byId('sidebar-job-state');
  const durationNode = byId('sidebar-duration');
  const dot = byId('sidebar-dot');
  if (!stateNode || !durationNode || !dot) return;
  const job = payload && payload.job ? payload.job : null;
  if (!job) {
    stateNode.textContent = t('sidebar.noJob');
    durationNode.textContent = t('sidebar.noJobDetail');
    dot.className = 'integrity-dot';
    return;
  }
  stateNode.textContent = t('sidebar.jobState', { status: statusLabel(job.status) });
  const seconds = jobDurationSeconds(job);
  if (seconds === null) {
    durationNode.textContent = t('sidebar.noJobDetail');
  } else {
    durationNode.textContent = t('sidebar.duration', {
      seconds: seconds.toFixed(1),
      made: job.stats ? job.stats.requestsMade : 0,
      max: job.scope && job.scope.rateLimit ? job.scope.rateLimit.maxRequests : 0,
    });
  }
  dot.className = 'integrity-dot';
  if (job.status === 'running') dot.classList.add('running');
  else if (job.status === 'stopped') dot.classList.add('warning');
  else if (job.status === 'failed') dot.classList.add('danger');
}

function readLanguage() {
  if (!I18N) return 'en';
  const name = `${I18N.cookieName}=`;
  const parts = document.cookie ? document.cookie.split(';') : [];
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(name)) {
      const value = decodeURIComponent(trimmed.slice(name.length));
      if (LANGUAGES.includes(value)) return value;
    }
  }
  return DEFAULT_LANGUAGE;
}

function writeLanguage(language) {
  if (!I18N) return;
  document.cookie = `${I18N.cookieName}=${encodeURIComponent(language)}; path=/; max-age=31536000; samesite=lax`;
}

function dictionaryFor(language) {
  if (!I18N || !I18N.dictionaries) return {};
  return I18N.dictionaries[language] || I18N.dictionaries[DEFAULT_LANGUAGE] || {};
}

function lookup(source, key) {
  let value = source;
  for (const part of String(key).split('.')) {
    if (!value || typeof value !== 'object' || !(part in value)) return undefined;
    value = value[part];
  }
  return typeof value === 'string' ? value : undefined;
}

function interpolate(template, params) {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name) => {
    return Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match;
  });
}

function t(key, params) {
  const current = lookup(dictionaryFor(currentLanguage), key);
  const fallback = lookup(dictionaryFor(DEFAULT_LANGUAGE), key);
  const template = current !== undefined ? current : fallback !== undefined ? fallback : key;
  return interpolate(template, params);
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'checked') node.checked = Boolean(value);
      else if (key === 'value') node.value = value;
      else if (key === 'disabled') node.disabled = Boolean(value);
      else if (key === 'required') node.required = Boolean(value);
      else node.setAttribute(key, value);
    }
  }
  if (children !== undefined && children !== null) {
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === undefined || child === null) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
  }
  return node;
}

function statusLabel(status) {
  const dict = dictionaryFor(currentLanguage);
  return dict.status && dict.status[status] ? dict.status[status] : status;
}

function translateServerText(message) {
  if (!message) return '';
  return String(message);
}

function errorText(error) {
  if (!error) return '-';
  if (error.i18nKey) return t(error.i18nKey, error.i18nParams);
  if (error.serverMessage) return translateServerText(error.serverMessage);
  if (error.status) return t('errors.requestFailed', { status: error.status });
  return error.message ? String(error.message) : String(error);
}

function renderNotice() {
  if (!noticeState) {
    notice.textContent = '';
    notice.classList.remove('error');
    notice.hidden = true;
    return;
  }
  let message = '';
  if (noticeState.key) {
    const params = Object.assign({}, noticeState.params || {});
    if (noticeState.error) params.message = errorText(noticeState.error);
    message = t(noticeState.key, params);
  } else if (noticeState.serverMessage) {
    message = translateServerText(noticeState.serverMessage);
  } else {
    message = noticeState.raw || '';
  }
  notice.textContent = message;
  notice.classList.toggle('error', noticeState.level === 'error');
  notice.hidden = !message;
}

function setNoticeKey(key, params, isError) {
  noticeState = { level: isError ? 'error' : 'info', key, params };
  renderNotice();
}

function showError(error) {
  if (error && error.serverMessage) {
    noticeState = { level: 'error', serverMessage: error.serverMessage };
  } else if (error && error.status) {
    noticeState = { level: 'error', key: 'errors.requestFailed', params: { status: error.status } };
  } else {
    noticeState = { level: 'error', raw: error && error.message ? error.message : String(error) };
  }
  renderNotice();
}

function updateThemeControl() {
  const button = byId('theme-toggle');
  if (!button || !window.PentestTheme) return;
  const dark = window.PentestTheme.current() === 'dark';
  const label = t(dark ? 'theme.toLight' : 'theme.toDark');
  button.setAttribute('aria-label', label);
  button.setAttribute('title', label);
}

function updateLanguageSwitcher() {
  const switcher = document.querySelector('.lang-switcher');
  if (!switcher) return;
  const dict = dictionaryFor(currentLanguage);
  switcher.setAttribute('aria-label', t('language.label'));
  for (const button of switcher.querySelectorAll('[data-lang]')) {
    const value = button.getAttribute('data-lang');
    const active = value === currentLanguage;
    button.setAttribute('aria-checked', active ? 'true' : 'false');
    button.setAttribute('tabindex', active ? '0' : '-1');
    const label = value === 'id' ? dict.language.indonesia : dict.language.english;
    button.setAttribute('aria-label', label);
    button.setAttribute('title', label);
  }
}

function syncLocalizedDefaults(force) {
  const english = dictionaryFor(DEFAULT_LANGUAGE);
  for (const fieldNode of document.querySelectorAll('[data-default-key]')) {
    const key = fieldNode.getAttribute('data-default-key');
    const nextDefault = t(key);
    const previousDefault = lastDefaults.has(fieldNode) ? lastDefaults.get(fieldNode) : lookup(english, key);
    if (force || fieldNode.value === previousDefault) fieldNode.value = nextDefault;
    lastDefaults.set(fieldNode, nextDefault);
  }
}

function setButtonLabel(buttonId, key) {
  const button = byId(buttonId);
  if (!button) return;
  const label = button.querySelector('[data-button-label]');
  if (label) label.textContent = t(key);
}

function updateBusyLabels() {
  const validateLoading = busy && busyMode === 'validate';
  const approveLoading = busy && busyMode === 'approve';
  setButtonLabel('validate-btn', validateLoading ? 'scope.validating' : 'scope.validate');
  setButtonLabel('approve-btn', approveLoading ? 'plan.approving' : 'plan.approve');
}

function applyStaticTranslations() {
  document.documentElement.lang = currentLanguage;
  document.title = t('meta.title');
  for (const node of document.querySelectorAll('[data-i18n]')) {
    node.textContent = t(node.getAttribute('data-i18n'));
  }
  for (const node of document.querySelectorAll('[data-i18n-placeholder]')) {
    node.setAttribute('placeholder', t(node.getAttribute('data-i18n-placeholder')));
  }
  for (const node of document.querySelectorAll('[data-i18n-aria]')) {
    node.setAttribute('aria-label', t(node.getAttribute('data-i18n-aria')));
  }
  syncLocalizedDefaults(false);
  updateLanguageSwitcher();
  updateThemeControl();
  updateBusyLabels();
  updateBreadcrumb();
  updateSidebarStatus(lastPayload);
  updateNavBadges();
}

function rerenderTranslatedViews() {
  if (draftJob && !byId('plan-card').hidden) renderPlan(draftJob);
  if (lastPayload && currentJobId) renderPayload(lastPayload);
  renderScheduleNotice();
  renderSchedules();
}

function setLanguage(language, persist) {
  if (!LANGUAGES.includes(language)) return;
  currentLanguage = language;
  if (persist !== false) writeLanguage(language);
  applyStaticTranslations();
  rerenderTranslatedViews();
  renderNotice();
  if (busy) setBusy(true, busyMode);
}

function formatTime(value) {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(currentLanguage === 'id' ? 'id-ID' : 'en-US');
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '-';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fillFacts(container, pairs) {
  container.replaceChildren();
  for (const [label, value] of pairs) {
    container.appendChild(
      el('div', null, [
        el('dt', { text: label }),
        el('dd', { text: value === undefined || value === null || value === '' ? '-' : String(value) }),
      ]),
    );
  }
}

async function api(path, options) {
  const opts = options || {};
  const headers = { 'X-App-Token': APP_TOKEN };
  let body;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, { method: opts.method || 'GET', headers, body, cache: 'no-store' });
  } catch (error) {
    const unreachable = new Error('Could not reach the local app server. Is it still running?');
    unreachable.i18nKey = 'errors.unreachable';
    throw unreachable;
  }
  if (!res.ok) {
    let serverMessage = '';
    try {
      const data = await res.json();
      if (Array.isArray(data.errors) && data.errors.length > 0) serverMessage = data.errors.join('\n');
      else if (data.error) serverMessage = String(data.error);
    } catch (parseError) {
      const text = await res.text().catch(() => '');
      if (text) serverMessage = text.trim();
    }
    const error = new Error(serverMessage || `Request failed (HTTP ${res.status})`);
    error.status = res.status;
    if (serverMessage) error.serverMessage = serverMessage;
    throw error;
  }
  return res;
}

function triggerDownload(text, fileName, mime) {
  const blob = new Blob([text], { type: mime || 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function collectScope() {
  const rateRaw = form.elements.namedItem('ratePerSecond').value;
  const maxRaw = form.elements.namedItem('maxRequests').value;
  return {
    owner: form.elements.namedItem('owner').value,
    target: form.elements.namedItem('target').value,
    exclusions: form.elements.namedItem('exclusions').value,
    environment: form.elements.namedItem('environment').value,
    timeWindow: form.elements.namedItem('timeWindow').value,
    allowedTechniques: form.elements.namedItem('allowedTechniques').value,
    ratePerSecond: rateRaw === '' ? undefined : Number(rateRaw),
    maxRequests: maxRaw === '' ? undefined : Number(maxRaw),
    allowRaise: !!form.elements.namedItem('allowRaise').checked,
    ...(sealedAccount
      ? {
          accountId: sealedAccount.accountId,
          reuseAccountConfirmed: !!form.elements.namedItem('reuseAccountConfirmed').checked,
        }
      : {
          accountUsername: form.elements.namedItem('accountUsername').value,
          accountPassword: form.elements.namedItem('accountPassword').value,
        }),
    retainAccountAfterJob: !!form.elements.namedItem('retainAccountAfterJob').checked,
    loginEndpoint: form.elements.namedItem('loginEndpoint').value,
    allowLoginBurst: !!form.elements.namedItem('allowLoginBurst').checked,
    jwtToken: form.elements.namedItem('jwtToken').value,
    extraPaths: form.elements.namedItem('extraPaths').value,
    rawEvidence: !!form.elements.namedItem('rawEvidence').checked,
    localOwnershipDeclared: !!form.elements.namedItem('localOwnershipDeclared').checked,
    outputDir: form.elements.namedItem('outputDir').value,
    stopConditions: form.elements.namedItem('stopConditions').value,
  };
}

function clearAccountInputs() {
  const user = form.elements.namedItem('accountUsername');
  const pass = form.elements.namedItem('accountPassword');
  if (user) user.value = '';
  if (pass) pass.value = '';
}

function renderSealedAccount() {
  const label = byId('sealed-account-label');
  const reuseLine = byId('reuse-account-line');
  if (label) label.textContent = sealedAccount ? sealedAccount.label : '';
  if (reuseLine) reuseLine.hidden = !(sealedAccount && sealedAccount.reuseConfirmationRequired);
}

async function sealAccountFromForm() {
  const user = form.elements.namedItem('accountUsername').value;
  const pass = form.elements.namedItem('accountPassword').value;
  if (!user && !pass) return false;
  try {
    const res = await api('/api/accounts/seal', { method: 'POST', body: { username: user, password: pass } });
    const data = await res.json();
    sealedAccount = {
      accountId: data.accountId,
      label: data.label,
      reuseConfirmationRequired: !!data.reuseConfirmationRequired,
    };
    const reuse = form.elements.namedItem('reuseAccountConfirmed');
    if (reuse) reuse.checked = false;
    renderSealedAccount();
    return true;
  } finally {
    // The plaintext fields are cleared no matter whether sealing succeeded;
    // the raw values are never shown or kept in the page again.
    clearAccountInputs();
  }
}

async function refreshSealedAccountMeta() {
  if (!sealedAccount) return;
  try {
    const res = await api(`/api/accounts/${sealedAccount.accountId}`);
    const data = await res.json();
    sealedAccount = {
      accountId: data.accountId,
      label: data.label,
      reuseConfirmationRequired: !!data.reuseConfirmationRequired,
    };
  } catch (error) {
    if (error.status === 404) sealedAccount = null;
    else throw error;
  }
  renderSealedAccount();
}

async function ensureAccountSealed() {
  if (sealedAccount) {
    const hasNewInput = Boolean(
      form.elements.namedItem('accountUsername').value || form.elements.namedItem('accountPassword').value,
    );
    if (hasNewInput) sealedAccount = null;
  }
  if (!sealedAccount) {
    const sealedNow = await sealAccountFromForm();
    if (!sealedNow) return;
  } else {
    await refreshSealedAccountMeta();
  }
  if (sealedAccount && sealedAccount.reuseConfirmationRequired) {
    const confirmed = !!form.elements.namedItem('reuseAccountConfirmed').checked;
    if (!confirmed) throw new Error(t('errors.accountReuseConfirm'));
  }
}

function updateScheduleFrequencyFields() {
  const select = byId('schedule-frequency');
  if (!select) return;
  const frequency = select.value;
  byId('schedule-once-line').hidden = frequency !== 'once';
  byId('schedule-time-line').hidden = frequency === 'once';
  byId('schedule-weekday-line').hidden = frequency !== 'weekly';
  byId('schedule-day-line').hidden = frequency !== 'monthly';
  if (frequency !== 'once' && !byId('schedule-time-of-day').value) {
    byId('schedule-time-of-day').value = '10:00';
  }
}

function buildSchedulePayload() {
  const frequency = byId('schedule-frequency').value;
  const payload = {
    name: byId('schedule-name').value.trim() || undefined,
    frequency,
    windowStart: byId('schedule-window-start').value.trim(),
    windowEnd: byId('schedule-window-end').value.trim(),
    maxDurationSeconds: Number(byId('schedule-max-duration').value),
    scope: collectScope(),
  };
  if (frequency === 'once') {
    const raw = byId('schedule-scheduled-at').value;
    if (raw) {
      const parsed = new Date(raw);
      payload.scheduledAt = Number.isNaN(parsed.getTime()) ? raw : parsed.toISOString();
    }
  } else {
    payload.timeOfDay = byId('schedule-time-of-day').value;
    if (frequency === 'weekly') payload.weekday = Number(byId('schedule-weekday').value);
    if (frequency === 'monthly') payload.dayOfMonth = Number(byId('schedule-day-of-month').value);
  }
  return payload;
}

function renderScheduleNotice() {
  const node = byId('schedule-notice');
  if (!node) return;
  if (!scheduleNoticeState) {
    node.textContent = '';
    node.classList.remove('error');
    node.hidden = true;
    return;
  }
  const message = scheduleNoticeState.key
    ? t(scheduleNoticeState.key, scheduleNoticeState.params)
    : scheduleNoticeState.raw || '';
  node.textContent = message;
  node.classList.toggle('error', scheduleNoticeState.level === 'error');
  node.hidden = !message;
}

function setScheduleNoticeKey(key, params, isError) {
  scheduleNoticeState = { level: isError ? 'error' : 'info', key, params };
  renderScheduleNotice();
}

function setScheduleNoticeRaw(message, isError) {
  scheduleNoticeState = message ? { level: isError ? 'error' : 'info', raw: message } : null;
  renderScheduleNotice();
}

function renderSchedules() {
  const list = byId('schedule-list');
  if (!list) return;
  list.replaceChildren();
  if (schedules.length === 0) {
    list.appendChild(el('p', { class: 'hint', text: t('schedule.empty') }));
    updateNavBadges();
    return;
  }
  for (const schedule of schedules) {
    const item = el('div', { class: 'schedule-item' });
    const heading = `${schedule.name || schedule.id} (${t(`schedule.freq.${schedule.frequency}`)})`;
    item.appendChild(el('h3', { text: heading }));
    const facts = el('dl', { class: 'facts' });
    item.appendChild(facts);
    fillFacts(facts, [
      [t('schedule.colId'), schedule.id],
      [t('schedule.colNextRun'), formatTime(schedule.nextRunAt)],
      [t('schedule.colWindow'), `${schedule.windowStart} - ${schedule.windowEnd}`],
      [t('schedule.colMaxDuration'), `${schedule.maxDurationSeconds}s`],
      [t('schedule.colTarget'), schedule.scope && schedule.scope.target ? schedule.scope.target : '-'],
      [t('schedule.colIndex'), schedule.indexFile || '-'],
    ]);
    const runs = Array.isArray(schedule.runs) ? schedule.runs.slice(-5).reverse() : [];
    if (runs.length > 0) {
      item.appendChild(el('p', { class: 'hint', text: t('schedule.colRuns') }));
      for (const run of runs) {
        const line = t('schedule.runLine', {
          status: run.status,
          scheduled: formatTime(run.scheduledFor),
          finished: formatTime(run.finishedAt),
          reason: run.reason || '-',
        });
        item.appendChild(el('p', { class: 'hint', text: `${line}${run.archiveDir ? ` :: ${run.archiveDir}` : ''}` }));
      }
    }
    list.appendChild(item);
  }
  updateNavBadges();
}

async function loadSchedules() {
  try {
    const res = await api('/api/schedules');
    const data = await res.json();
    schedules = Array.isArray(data.schedules) ? data.schedules : [];
    renderSchedules();
  } catch (error) {
    setScheduleNoticeRaw(errorText(error), true);
  }
}

function updateLoginWarning() {
  const box = form.elements.namedItem('allowLoginBurst');
  const warning = byId('login-burst-warning');
  if (box && warning) warning.hidden = !box.checked;
}

function renderOwnershipStatus(text) {
  const node = byId('ownership-status');
  if (node) node.textContent = text || '';
}

function renderPlan(job) {
  const plan = job.plan;
  byId('plan-state').textContent = t('plan.awaiting');
  const scope = job.scope;
  const ownership = scope.ownership ? `${scope.ownership.method} (${scope.ownership.domain})` : '-';
  const facts = [
    [t('plan.facts.jobId'), job.id],
    [t('plan.facts.target'), plan.target],
    [t('plan.facts.kind'), t(plan.kind === 'http' ? 'plan.kindHttp' : 'plan.kindFolder')],
    [t('plan.facts.rate'), plan.limits.requestsPerSecond],
    [t('plan.facts.maxRequests'), plan.limits.maxRequests],
    [t('plan.facts.estimated'), plan.kind === 'http' ? plan.estimatedMaxRequests : t('plan.estimatedNa')],
    [t('plan.facts.timeout'), `${plan.limits.timeoutMs} ms`],
    [t('plan.facts.maxResponse'), formatBytes(plan.limits.maxResponseBytes)],
    [t('plan.facts.outputDir'), scope.outputDir],
    [
      t('plan.facts.testAccounts'),
      scope.testAccountsProvided
        ? `${scope.testAccountLabel || 'akun uji #1'} (${t('plan.accountsProvided')})`
        : t('plan.accountsNone'),
    ],
    [t('plan.facts.loginEndpoint'), scope.loginEndpoint || t('plan.none')],
    [t('plan.facts.loginBurst'), scope.allowLoginBurst ? t('plan.yes') : t('plan.no')],
    [t('plan.facts.jwt'), scope.jwtProvided ? t('plan.yes') : t('plan.no')],
    [t('plan.facts.rawEvidence'), scope.rawEvidence ? t('plan.yes') : t('plan.no')],
    [t('plan.facts.ownership'), ownership],
    [t('plan.facts.catalog'), job.catalogSha256.slice(0, 16)],
  ];
  fillFacts(byId('plan-facts'), facts);

  const checksBody = byId('plan-checks');
  checksBody.replaceChildren();
  for (const check of plan.checks) {
    checksBody.appendChild(
      el('tr', null, [
        el('td', { class: 'mono', text: check.id }),
        el('td', { text: check.kategori }),
        el('td', { text: check.titik_uji }),
        el('td', { text: check.metode }),
        el('td', { class: 'mono', text: check.otomasi }),
        el('td', null, el('span', { class: `status status-plan-${check.planned.replace(/\s+/g, '-')}`, text: check.planned })),
        el('td', { text: check.plannedReason || '-' }),
      ]),
    );
  }
  byId('plan-empty').hidden = true;
  byId('plan-card').hidden = false;
  if (!busy) {
    byId('approve-btn').disabled = false;
    byId('discard-btn').disabled = false;
  }
  updateNavBadges();
  updateBreadcrumb();
}

function hideJobViews() {
  for (const id of [
    'job-card',
    'categories-card',
    'coverage-card',
    'manual-card',
    'findings-card',
    'fix-prompts-card',
    'candidates-card',
    'logs-card',
  ]) {
    byId(id).hidden = true;
  }
  byId('results-empty').hidden = false;
  resetKpis();
  updateSidebarStatus(null);
  updateNavBadges();
  updateBreadcrumb();
}

function renderJob(payload) {
  const job = payload.job;
  byId('results-empty').hidden = true;
  byId('job-card').hidden = false;
  const pill = byId('job-status');
  pill.textContent = statusLabel(job.status);
  pill.className = `pill ${job.status}`;
  byId('job-id-line').textContent = t(job.kind === 'http' ? 'job.idLineHttp' : 'job.idLineFolder', { id: job.id });

  const rows = payload.coverage || [];
  const total = rows.length;
  const done = rows.filter((row) => row.status !== 'Belum').length;
  const percent = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
  byId('progress-fill').style.width = `${percent}%`;

  fillFacts(byId('job-facts'), [
    [t('job.facts.status'), statusLabel(job.status)],
    [t('job.facts.target'), job.scope.target],
    [t('job.facts.requests'), `${job.stats.requestsMade} / ${job.scope.rateLimit.maxRequests}`],
    [t('job.facts.rate'), t('job.rateValue', { rate: job.scope.rateLimit.requestsPerSecond })],
    [t('job.facts.approved'), formatTime(job.approvedAt)],
    [t('job.facts.started'), formatTime(job.startedAt)],
    [t('job.facts.finished'), formatTime(job.finishedAt)],
    [t('job.facts.stopReason'), job.stopReason ? translateServerText(job.stopReason) : '-'],
    [t('job.facts.error'), job.error ? translateServerText(job.error) : '-'],
    [t('job.facts.jobFolder'), job.jobDir || t('job.folderCreated')],
    [
      t('job.facts.catalogHashes'),
      `${job.catalogSha256.slice(0, 12)} / ${job.pathsSha256.slice(0, 12)} / ${job.baselineSha256.slice(0, 12)}`,
    ],
  ]);

  let message = '';
  if (job.error) message = t('job.errorPrefix', { message: translateServerText(job.error) });
  else if (job.stopReason) message = t('job.stoppedPrefix', { reason: translateServerText(job.stopReason) });
  const messageBox = byId('job-message');
  messageBox.textContent = message;
  messageBox.hidden = !message;

  const running = job.status === 'running';
  const budgetExhausted = job.kind === 'http' && job.stats.requestsMade >= job.scope.rateLimit.maxRequests;
  byId('stop-btn').disabled = busy || !running;
  byId('resume-btn').disabled = busy || !(job.status === 'stopped' || job.status === 'failed') || budgetExhausted;
  const hasArtifacts = job.status !== 'draft';
  for (const button of document.querySelectorAll('[data-artifact]')) {
    button.disabled = busy || !hasArtifacts;
  }
  byId('load-fix-prompts-btn').disabled = busy || !hasArtifacts;
  updateKpis(payload);
  updateSidebarStatus(payload);
  updateNavBadges();
  updateBreadcrumb();
}

function renderCategories(payload) {
  byId('categories-card').hidden = false;
  const body = byId('categories-body');
  body.replaceChildren();
  for (const summary of payload.categories || []) {
    body.appendChild(
      el('tr', null, [
        el('td', { class: 'mono', text: summary.kategori }),
        el('td', { class: 'mono', text: summary.total }),
        el('td', { class: 'mono', text: summary.otomatis }),
        el('td', { class: 'mono', text: summary.manual }),
        el('td', { class: 'mono', text: summary.belum }),
        el('td', { class: 'mono', text: summary.temuan }),
        el('td', { class: 'mono', text: summary.bersih }),
        el('td', { class: 'mono', text: summary.tidakBisa }),
        el('td', null, el('span', { class: `status status-cat-${summary.status.replace(/\s+/g, '-')}`, text: summary.status })),
      ]),
    );
  }
}

function renderCoverage(payload) {
  byId('coverage-card').hidden = false;
  const counts = { TEMUAN: 0, BERSIH: 0, 'TIDAK BISA DIUJI': 0, Belum: 0 };
  for (const row of payload.coverage) {
    counts[row.status] = (counts[row.status] || 0) + 1;
  }
  const countsBox = byId('coverage-counts');
  countsBox.replaceChildren(
    el('span', { class: 'count-chip temuan', text: `TEMUAN ${counts.TEMUAN}` }),
    el('span', { class: 'count-chip bersih', text: `BERSIH ${counts.BERSIH}` }),
    el('span', { class: 'count-chip tidak', text: `TIDAK BISA DIUJI ${counts['TIDAK BISA DIUJI']}` }),
    el('span', { class: 'count-chip belum', text: `Belum ${counts.Belum}` }),
  );

  const body = byId('coverage-body');
  body.replaceChildren();
  const sourceLabel = {
    auto: t('coverage.sourceAuto'),
    manual: t('coverage.sourceManual'),
    tidak_bisa: t('coverage.sourceTidak'),
    folder: t('coverage.sourceFolder'),
  };
  for (const row of payload.coverage) {
    const statusClass =
      row.status === 'TEMUAN'
        ? 'status-temuan'
        : row.status === 'BERSIH'
          ? 'status-bersih'
          : row.status === 'Belum'
            ? 'status-belum'
            : 'status-tidak';
    body.appendChild(
      el('tr', null, [
        el('td', { class: 'mono', text: row.id }),
        el('td', { text: row.kategori }),
        el('td', { text: row.titik_uji }),
        el('td', { text: row.metode }),
        el('td', { class: 'mono', text: row.otomasi }),
        el('td', { text: row.hasil || '-' }),
        el('td', null, el('span', { class: `status ${statusClass}`, text: row.status })),
        el('td', { class: 'mono', text: sourceLabel[row.source] || row.source }),
        el('td', { text: row.alasan || '-' }),
      ]),
    );
  }
}

function manualDraftFor(check, payload) {
  const cached = manualEdits.get(check.id);
  if (cached) return cached;
  const saved = payload.job.manual[check.id];
  const usable = saved && saved.status && (check.id !== 'J2' || saved.dumpedUsersTable === true);
  if (check.id === 'J2' && !payload.canFillJ2 && !usable) {
    return {
      status: 'TIDAK BISA DIUJI',
      evidence: '',
      notes: '',
      suggestedFix: '',
      dumpedUsersTable: false,
    };
  }
  return {
    status: usable ? saved.status : 'Belum',
    evidence: usable ? saved.evidence || '' : '',
    notes: usable ? saved.notes || '' : '',
    suggestedFix: usable ? saved.suggestedFix || '' : '',
    dumpedUsersTable: usable ? saved.dumpedUsersTable === true : false,
  };
}

function syncManualDraft(event) {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  const card = target.closest('.manual-card');
  if (!card) return;
  const checkId = card.getAttribute('data-check-id');
  if (!checkId) return;
  const statusNode = card.querySelector('[name="manual-status"]');
  const evidenceNode = card.querySelector('[name="manual-evidence"]');
  const notesNode = card.querySelector('[name="manual-notes"]');
  const fixNode = card.querySelector('[name="manual-fix"]');
  const dumpNode = card.querySelector('[name="manual-dumped"]');
  const draft = {
    status: statusNode ? statusNode.value : 'Belum',
    evidence: evidenceNode ? evidenceNode.value : '',
    notes: notesNode ? notesNode.value : '',
    suggestedFix: fixNode ? fixNode.value : '',
    dumpedUsersTable: dumpNode ? dumpNode.checked : false,
  };
  if (evidenceNode) {
    evidenceNode.required = draft.status === 'TEMUAN' || draft.status === 'BERSIH';
  }
  manualEdits.set(checkId, draft);
}

function createManualCard(check, payload) {
  const isJ2 = check.id === 'J2';
  const lockedJ2 = isJ2 && !payload.canFillJ2;
  const draft = manualDraftFor(check, payload);
  const card = el('article', { class: 'manual-card', 'data-check-id': check.id });

  const headChildren = [
    el('div', null, [
      el('div', { class: 'finding-id', text: `${check.id} - ${check.titik_uji}` }),
      el('div', { class: 'manual-badges' }, [
        el('span', { class: 'status status-badge', text: check.kategori }),
        el('span', { class: 'status status-badge', text: isJ2 ? t('manual.j2Badge') : t('manual.manualBadge') }),
      ]),
    ]),
  ];
  card.appendChild(el('div', { class: 'manual-head' }, headChildren));

  const severity = check.severity_default
    ? `${check.severity_default.level} (CVSS ${check.severity_default.cvss_score})`
    : t('manual.severityTriage');
  const facts = el('dl', { class: 'facts manual-facts' });
  const addFact = (label, value) => {
    facts.appendChild(
      el('div', null, [el('dt', { text: label }), el('dd', { text: value === undefined || value === null || value === '' ? '-' : String(value) })]),
    );
  };
  addFact(t('manual.otomatis'), check.otomasi);
  addFact(t('manual.titikUji'), check.titik_uji);
  addFact(t('manual.metode'), check.metode);
  addFact(t('manual.prasyarat'), check.prasyarat);
  addFact(t('manual.kriteriaTemuan'), check.kriteria_temuan);
  addFact(t('manual.kriteriaBersih'), check.kriteria_bersih);
  addFact(t('manual.severity'), severity);
  addFact(t('manual.catatanSeverity'), check.catatan_severity || '-');
  card.appendChild(facts);

  if (isJ2) {
    card.appendChild(
      el('p', { class: 'warning-inline' }, [
        el('strong', { text: `${t('manual.fixedReason')}: ` }),
        t('manual.j2Reason'),
      ]),
    );
    if (lockedJ2) card.appendChild(el('p', { class: 'notice inline-note', text: t('manual.j2Locked') }));
  }

  const statusSelect = el('select', { name: 'manual-status', disabled: busy || lockedJ2 });
  const options = isJ2 ? (lockedJ2 ? ['TIDAK BISA DIUJI'] : ['Belum', 'TEMUAN']) : ['Belum', 'TEMUAN', 'BERSIH', 'TIDAK BISA DIUJI'];
  for (const value of options) {
    const option = el('option', { value, text: value });
    if (value === draft.status) option.selected = true;
    statusSelect.appendChild(option);
  }
  const evidenceArea = el('textarea', {
    name: 'manual-evidence',
    rows: '3',
    placeholder: t('manual.evidencePlaceholder'),
    disabled: busy || lockedJ2,
    required: draft.status === 'TEMUAN' || draft.status === 'BERSIH',
  });
  evidenceArea.value = draft.evidence;
  const notesInput = el('input', { name: 'manual-notes', type: 'text', autocomplete: 'off', disabled: busy || lockedJ2 });
  notesInput.value = draft.notes;
  const fixInput = el('input', { name: 'manual-fix', type: 'text', autocomplete: 'off', disabled: busy || lockedJ2 });
  fixInput.value = draft.suggestedFix;

  const formGrid = el('div', { class: 'manual-form' }, [
    el('label', null, [el('span', { text: t('manual.status') }), statusSelect]),
    el('label', { class: 'wide' }, [el('span', { text: t('manual.evidence') }), evidenceArea]),
    el('label', null, [el('span', { text: t('manual.notes') }), notesInput]),
    el('label', null, [el('span', { text: t('manual.suggestedFix') }), fixInput]),
  ]);
  card.appendChild(formGrid);

  if (check.id === 'F1' || check.id === 'F2') {
    const dumpInput = el('input', { name: 'manual-dumped', type: 'checkbox', checked: draft.dumpedUsersTable, disabled: busy || lockedJ2 });
    card.appendChild(el('label', { class: 'checkbox-line' }, [dumpInput, el('span', { text: t('manual.dumpedUsersTable') })]));
  }

  const errorLine = el('p', { class: 'manual-error', hidden: true });
  card.appendChild(errorLine);
  const saveButton = el('button', {
    type: 'button',
    class: 'primary',
    'data-save-manual': check.id,
    disabled: busy || lockedJ2,
    text: t('manual.save'),
  });
  card.appendChild(el('div', { class: 'actions end manual-actions' }, saveButton));
  return card;
}

function renderManual(payload) {
  const job = payload.job;
  const card = byId('manual-card');
  if (job.status === 'draft' || job.status === 'running') {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  const checks = payload.checks || [];
  manualList.replaceChildren();
  for (const check of checks) {
    if (check.otomasi !== 'manual' && check.id !== 'J2') continue;
    manualList.appendChild(createManualCard(check, payload));
  }
}

async function saveManualCard(checkId, card) {
  if (busy || !currentJobId) return;
  const statusNode = card.querySelector('[name="manual-status"]');
  const evidenceNode = card.querySelector('[name="manual-evidence"]');
  const notesNode = card.querySelector('[name="manual-notes"]');
  const fixNode = card.querySelector('[name="manual-fix"]');
  const dumpNode = card.querySelector('[name="manual-dumped"]');
  const errorLine = card.querySelector('.manual-error');
  const status = statusNode ? statusNode.value : 'Belum';
  const evidence = evidenceNode ? evidenceNode.value : '';
  const notes = notesNode ? notesNode.value : '';
  const suggestedFix = fixNode ? fixNode.value : '';
  const dumpedUsersTable = checkId === 'J2' ? status === 'TEMUAN' : dumpNode ? dumpNode.checked : false;

  if ((status === 'TEMUAN' || status === 'BERSIH') && evidence.trim() === '') {
    if (errorLine) {
      errorLine.textContent = t('manual.evidenceRequired');
      errorLine.hidden = false;
    }
    return;
  }
  setBusy(true, 'manual');
  if (errorLine) errorLine.hidden = true;
  try {
    const res = await api(`/api/jobs/${currentJobId}/manual/${checkId}`, {
      method: 'POST',
      body: { status, evidence, notes, suggestedFix, dumpedUsersTable },
    });
    const payload = await res.json();
    lastPayload = payload;
    manualEdits.delete(checkId);
    setNoticeKey('manual.saved', { id: checkId, status }, false);
    renderPayload(payload);
  } catch (error) {
    if (errorLine) {
      errorLine.textContent = errorText(error);
      errorLine.hidden = false;
    }
    showError(error);
  } finally {
    setBusy(false);
    if (currentJobId) schedulePoll();
  }
}

function evidenceText(item) {
  const lines = [];
  lines.push(`${item.request.method} ${item.request.url}`);
  for (const [key, value] of Object.entries(item.request.headers || {})) {
    lines.push(`${key}: ${value}`);
  }
  if (item.response) {
    lines.push('');
    lines.push(`HTTP ${item.response.status}`);
    for (const [key, value] of item.response.headers || []) {
      lines.push(`${key}: ${value}`);
    }
    if (item.response.signature) lines.push(`X-Signature: ${item.response.signature}`);
    if (item.response.note) lines.push(`X-Note: ${item.response.note}`);
    if (item.response.bodyExcerpt) lines.push(`Body excerpt: ${item.response.bodyExcerpt}`);
  }
  if (item.observation) {
    lines.push('');
    lines.push(`${t('findings.observation')}: ${item.observation}`);
  }
  return lines.join('\n');
}

function cleanStreakFor(findingId, retests) {
  let streak = 0;
  for (const record of retests) {
    if (record.findingId !== findingId) continue;
    if (record.status === 'TEMUAN') streak = 0;
    else if (record.status === 'BERSIH') streak += 1;
  }
  return streak;
}

function addFindingRow(dl, label, content) {
  const dd = el('dd');
  if (Array.isArray(content)) {
    for (const node of content) dd.appendChild(node);
  } else if (content instanceof Node) {
    dd.appendChild(content);
  } else {
    dd.textContent = content === undefined || content === null || content === '' ? '-' : String(content);
  }
  dl.appendChild(el('div', { class: 'row' }, [el('dt', { text: label }), dd]));
}

function createFindingCard(finding, job) {
  const card = el('article', { class: 'finding' });
  const lifeStatus = finding.lifecycleStatus || 'DITEMUKAN';
  const severityClass =
    finding.severityLevel === 'High' || finding.severityLevel === 'Critical' ? 'status-temuan' : 'status-tidak';
  card.appendChild(
    el('div', { class: 'finding-head' }, [
      el('div', null, [
        el('div', { class: 'finding-id', text: t('findings.checkLine', { id: finding.id, checkId: finding.checkId }) }),
        el('h3', { text: finding.title }),
        el('div', { class: 'manual-badges' }, [
          el('span', { class: 'status status-badge', text: finding.source === 'manual' ? t('findings.sourceManual') : t('findings.sourceAuto') }),
          el('span', { class: 'status status-life', text: t(`findings.life.${lifeStatus}`) }),
        ]),
      ]),
      el('span', { class: `status ${severityClass}`, text: finding.severityText }),
    ]),
  );

  const dl = el('dl');
  addFindingRow(dl, t('findings.asset'), finding.asset);
  addFindingRow(dl, t('findings.weakness'), finding.weakness);
  addFindingRow(dl, t('findings.severity'), finding.severityText);
  addFindingRow(dl, t('findings.summary'), finding.summary);
  const steps = el('ol');
  for (const step of finding.steps || []) steps.appendChild(el('li', { text: step }));
  addFindingRow(dl, t('findings.steps'), steps);
  addFindingRow(dl, t('findings.impact'), finding.impact);

  const evidenceWrap = el('div');
  if (finding.evidenceText) {
    evidenceWrap.appendChild(el('pre', { class: 'evidence-text', text: finding.evidenceText }));
  }
  for (const item of finding.evidence || []) {
    evidenceWrap.appendChild(
      el('div', { class: 'evidence-block' }, [
        el('div', { class: 'evidence-label', text: item.label }),
        el('pre', { text: evidenceText(item) }),
      ]),
    );
  }
  if (!finding.evidenceText && (!finding.evidence || finding.evidence.length === 0)) {
    evidenceWrap.appendChild(el('div', { class: 'empty', text: '-' }));
  }
  addFindingRow(dl, t('findings.evidence'), evidenceWrap);
  addFindingRow(dl, t('findings.fix'), finding.fix);
  addFindingRow(dl, t('findings.rootCause'), finding.rootCause);
  addFindingRow(dl, t('findings.whereToLook'), finding.whereToLook);
  const retestSteps = el('ol');
  for (const step of finding.retestSteps || []) retestSteps.appendChild(el('li', { text: step }));
  addFindingRow(dl, t('findings.retestSteps'), retestSteps);
  addFindingRow(dl, t('findings.notTested'), finding.notTested);
  addFindingRow(
    dl,
    t('findings.lifecycle'),
    `${lifeStatus} | first ${formatTime(finding.firstSeenAt)} | last ${formatTime(finding.lastSeenAt)} | fixed ${formatTime(finding.fixMarkedAt)} | verified ${formatTime(finding.verifiedAt)}`,
  );

  const retests = (job.retests || []).filter((record) => record.findingId === finding.id);
  const retestWrap = el('div');
  if (retests.length === 0) {
    retestWrap.appendChild(el('div', { class: 'empty', text: t('findings.noRetests') }));
  } else {
    const list = el('ul', { class: 'retest-list' });
    for (const record of retests) {
      list.appendChild(
        el('li', {
          text: `${formatTime(record.ranAt)} | ${record.mode} | ${record.status} | ${record.detail}`,
        }),
      );
    }
    retestWrap.appendChild(list);
  }
  addFindingRow(dl, t('findings.retests'), retestWrap);
  card.appendChild(dl);

  const actions = el('div', { class: 'finding-actions' });
  if (lifeStatus === 'DITEMUKAN' || lifeStatus === 'DIBUKA_LAGI') {
    const fixedButton = el('button', {
      type: 'button',
      class: 'primary',
      disabled: busy,
      text: t('findings.markFixed'),
    });
    fixedButton.addEventListener('click', () => markFindingFixed(finding.id));
    actions.appendChild(fixedButton);
  }
  if (lifeStatus === 'DIPERBAIKI' || lifeStatus === 'DIUJI_ULANG') {
    const streak = cleanStreakFor(finding.id, job.retests || []);
    if (finding.source === 'auto' && job.kind === 'http') {
      const autoButton = el('button', {
        type: 'button',
        disabled: busy,
        text: `${t('findings.autoRetest')} (${t('findings.cleanProgress', { count: streak })})`,
      });
      autoButton.addEventListener('click', () => retestFinding(finding.id, 'auto'));
      actions.appendChild(autoButton);
    }
    const retestWrapForm = el('div', { class: 'manual-retest' });
    const statusSelect = el('select', { 'data-retest-status': finding.id, disabled: busy });
    for (const value of ['BERSIH', 'TEMUAN', 'TIDAK BISA DIUJI']) {
      statusSelect.appendChild(el('option', { value, text: value }));
    }
    const evidenceArea = el('textarea', {
      rows: '2',
      placeholder: t('findings.retestEvidence'),
      'data-retest-evidence': finding.id,
      disabled: busy,
    });
    const recordButton = el('button', {
      type: 'button',
      disabled: busy,
      text: t('findings.recordRetest'),
    });
    recordButton.addEventListener('click', () =>
      retestFinding(finding.id, 'manual', statusSelect.value, evidenceArea.value, recordButton),
    );
    retestWrapForm.appendChild(el('label', null, [el('span', { text: t('findings.retestStatus') }), statusSelect]));
    retestWrapForm.appendChild(el('label', { class: 'wide' }, [el('span', { text: t('findings.retestEvidence') }), evidenceArea]));
    retestWrapForm.appendChild(el('div', { class: 'actions end' }, recordButton));
    actions.appendChild(retestWrapForm);
  }
  card.appendChild(actions);

  const promptWrap = el('div', { class: 'finding-prompt' });
  const loaded = fixPrompts && fixPrompts.jobId === job.id;
  const promptText = loaded ? fixPrompts.prompts[finding.id] : undefined;
  if (promptText) {
    promptWrap.appendChild(el('h4', { text: `${t('findings.fixPrompt')}: ${finding.id}` }));
    const downloadBtn = el('button', { type: 'button', text: t('findings.downloadPrompt') });
    downloadBtn.addEventListener('click', () => triggerDownload(promptText, `${finding.id}.md`));
    promptWrap.appendChild(downloadBtn);
    promptWrap.appendChild(el('pre', { class: 'code-block', text: promptText }));
  } else {
    const showButton = el('button', { type: 'button', disabled: busy, text: t('findings.showPrompt') });
    showButton.addEventListener('click', () => loadFixPrompts(true));
    promptWrap.appendChild(showButton);
  }
  card.appendChild(promptWrap);
  return card;
}

function renderFindings(payload) {
  byId('findings-card').hidden = false;
  findingsList.replaceChildren();
  if (!payload.findings || payload.findings.length === 0) {
    findingsList.appendChild(el('div', { class: 'empty', text: t('findings.empty') }));
    return;
  }
  for (const finding of payload.findings) {
    findingsList.appendChild(createFindingCard(finding, payload.job));
  }
}

function renderFixPromptsCard() {
  const card = byId('fix-prompts-card');
  const ready = fixPrompts && currentJobId && fixPrompts.jobId === currentJobId;
  card.hidden = !ready;
  if (!ready) return;
  const ids = Object.keys(fixPrompts.prompts || {}).sort();
  byId('fix-prompts-combined').textContent = fixPrompts.combined || t('fixPrompts.empty');
  const list = byId('fix-prompts-list');
  list.replaceChildren();
  if (ids.length === 0) {
    list.appendChild(el('div', { class: 'empty', text: t('fixPrompts.empty') }));
    return;
  }
  for (const id of ids) {
    const promptText = fixPrompts.prompts[id];
    const downloadBtn = el('button', { type: 'button', text: t('fixPrompts.download') });
    downloadBtn.addEventListener('click', () => triggerDownload(promptText, `${id}.md`));
    list.appendChild(
      el('div', { class: 'fix-prompt-item' }, [
        el('div', { class: 'fix-prompt-head' }, [el('h4', { text: id }), downloadBtn]),
        el('pre', { class: 'code-block', text: promptText }),
      ]),
    );
  }
}

function renderCandidates(job) {
  const card = byId('candidates-card');
  if (job.kind !== 'folder') {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  const summary = byId('folder-summary');
  const body = byId('candidates-body');
  body.replaceChildren();
  if (!job.folder) {
    summary.textContent = job.status === 'running' ? t('candidates.inProgress') : t('candidates.noResult');
    body.appendChild(el('tr', null, el('td', { colspan: '5', class: 'empty', text: t('candidates.noResultRow') })));
    return;
  }
  const folder = job.folder;
  const skipped = folder.skipped;
  summary.textContent = t('candidates.summary', {
    files: folder.scannedFiles,
    bytes: formatBytes(folder.scannedBytes),
    truncated: folder.truncated ? t('candidates.yes') : t('candidates.no'),
    dirs: skipped.dirs,
    symlinks: skipped.symlinks,
    binary: skipped.binary,
    tooLarge: skipped.tooLarge,
    limited: skipped.limited,
    manifests: folder.manifests.length > 0 ? folder.manifests.join(', ') : t('candidates.none'),
    candidates: folder.candidates.length,
  });
  if (folder.candidates.length === 0) {
    body.appendChild(el('tr', null, el('td', { colspan: '5', class: 'empty', text: t('candidates.empty') })));
    return;
  }
  for (const candidate of folder.candidates) {
    body.appendChild(
      el('tr', null, [
        el('td', { class: 'mono', text: `${candidate.patternId} (${candidate.pattern})` }),
        el('td', { class: 'mono', text: candidate.mappedCheck }),
        el('td', { class: 'mono', text: candidate.path }),
        el('td', { class: 'mono', text: candidate.line }),
        el('td', { text: candidate.reason }),
      ]),
    );
  }
}

function renderLogs(job) {
  byId('logs-card').hidden = false;
  const body = byId('logs-body');
  body.replaceChildren();
  if (job.logs.length === 0) {
    body.appendChild(el('tr', null, el('td', { colspan: '8', class: 'empty', text: t('logs.empty') })));
    return;
  }
  for (const entry of job.logs) {
    body.appendChild(
      el('tr', null, [
        el('td', { class: 'mono', text: formatTime(entry.time) }),
        el('td', { class: 'mono', text: entry.kind || 'http' }),
        el('td', { class: 'mono', text: entry.checkId || '-' }),
        el('td', { class: 'mono', text: entry.method }),
        el('td', { class: 'mono', text: entry.url }),
        el('td', { class: 'mono', text: entry.status === undefined ? '-' : entry.status }),
        el('td', { class: 'mono', text: entry.ms === undefined ? '-' : entry.ms }),
        el('td', { text: entry.error || '-' }),
      ]),
    );
  }
}

function renderPayload(payload) {
  const job = payload.job;
  if (renderedJobId !== job.id) {
    renderedJobId = job.id;
    fixPrompts = null;
    manualEdits.clear();
  }
  renderJob(payload);
  renderCategories(payload);
  renderCoverage(payload);
  renderManual(payload);
  renderFindings(payload);
  renderFixPromptsCard();
  renderCandidates(job);
  renderLogs(job);
  updateNavBadges();
}

function stopPolling() {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function schedulePoll() {
  stopPolling();
  pollTimer = setTimeout(pollCurrentJob, 500);
}

async function pollCurrentJob() {
  pollTimer = null;
  const jobId = currentJobId;
  if (!jobId) return;
  try {
    const res = await api(`/api/jobs/${jobId}`);
    const payload = await res.json();
    if (currentJobId !== jobId) return;
    lastPayload = payload;
    renderPayload(payload);
    if (payload.job.status === 'running') schedulePoll();
  } catch (error) {
    if (error.status === 404) {
      stopPolling();
      currentJobId = null;
      lastPayload = null;
      sessionStorage.removeItem(JOB_KEY);
      resetKpis();
      updateSidebarStatus(null);
      updateNavBadges();
      updateBreadcrumb();
      setNoticeKey('errors.jobGone', undefined, true);
      return;
    }
    noticeState = { level: 'error', key: 'errors.refreshFailed', error };
    renderNotice();
    schedulePoll();
  }
}

function refreshControlState() {
  byId('validate-btn').disabled = busy;
  byId('reset-btn').disabled = busy;
  for (const id of ['schedule-create-btn', 'schedule-tick-btn', 'schedule-refresh-btn']) {
    const button = byId(id);
    if (button) button.disabled = busy;
  }
  if (draftJob) {
    byId('approve-btn').disabled = busy;
    byId('discard-btn').disabled = busy;
  } else {
    byId('approve-btn').disabled = true;
    byId('discard-btn').disabled = true;
  }
  if (lastPayload) {
    renderJob(lastPayload);
  } else {
    byId('stop-btn').disabled = true;
    byId('resume-btn').disabled = true;
    for (const button of document.querySelectorAll('[data-artifact]')) button.disabled = true;
    byId('load-fix-prompts-btn').disabled = true;
  }
  updateNavBadges();
  updateBreadcrumb();
}

function setBusy(value, mode) {
  busy = value;
  busyMode = value ? mode || null : null;
  document.querySelector('main').setAttribute('aria-busy', value ? 'true' : 'false');
  if (value) {
    for (const id of ACTION_BUTTON_IDS) {
      const button = byId(id);
      if (button) button.disabled = true;
    }
  }
  updateBusyLabels();
  if (!value) {
    refreshControlState();
    if (lastPayload && currentJobId) renderPayload(lastPayload);
  }
}

async function markFindingFixed(findingId) {
  if (busy || !currentJobId) return;
  let reloadPrompts = false;
  setBusy(true, 'finding');
  try {
    const res = await api(`/api/jobs/${currentJobId}/findings/${findingId}/mark-fixed`, { method: 'POST' });
    const payload = await res.json();
    lastPayload = payload;
    reloadPrompts = Boolean(fixPrompts && fixPrompts.jobId === payload.job.id);
    setNoticeKey('findings.markedFixed', { id: findingId }, false);
    renderPayload(payload);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
    if (reloadPrompts) loadFixPrompts(false);
    if (currentJobId) schedulePoll();
  }
}

async function retestFinding(findingId, mode, status, evidence, button) {
  if (busy || !currentJobId) return;
  if (mode === 'manual' && (status === 'BERSIH' || status === 'TEMUAN') && String(evidence || '').trim() === '') {
    if (button) {
      const parent = button.closest('.manual-retest');
      if (parent) {
        parent.appendChild(el('p', { class: 'manual-error', text: t('manual.evidenceRequired') }));
      }
    }
    return;
  }
  let reloadPrompts = false;
  setBusy(true, 'retest');
  try {
    const body = mode === 'auto' ? { findingId, mode } : { findingId, mode, status, evidence };
    const res = await api(`/api/jobs/${currentJobId}/retest`, { method: 'POST', body });
    const payload = await res.json();
    lastPayload = payload;
    reloadPrompts = Boolean(fixPrompts && fixPrompts.jobId === payload.job.id);
    const latest = (payload.job.retests || []).filter((record) => record.findingId === findingId).slice(-1)[0];
    setNoticeKey('findings.retestRecorded', { id: findingId, status: latest ? latest.status : '-' }, false);
    renderPayload(payload);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
    if (reloadPrompts) loadFixPrompts(false);
    if (currentJobId) schedulePoll();
  }
}

async function loadFixPrompts(showNotice) {
  if (busy || !currentJobId) return;
  const jobId = currentJobId;
  try {
    const res = await api(`/api/jobs/${jobId}/fix-prompts`);
    const data = await res.json();
    fixPrompts = { jobId, combined: data.combined || '', prompts: data.prompts || {} };
    if (showNotice !== false) {
      const hasPrompts = Object.keys(fixPrompts.prompts).length > 0;
      setNoticeKey(hasPrompts ? 'job.fixPromptsLoaded' : 'job.fixPromptsEmpty', undefined, false);
    }
    if (lastPayload && lastPayload.job.id === jobId) renderPayload(lastPayload);
  } catch (error) {
    showError(error);
  }
}

async function downloadArtifact(fileName) {
  if (busy || !currentJobId) return;
  try {
    const jobId = currentJobId;
    const res = await api(`/api/jobs/${jobId}/artifacts/${encodeURIComponent(fileName)}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${jobId}-${fileName}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setNoticeKey('job.artifactExported', { file: fileName }, false);
  } catch (error) {
    showError(error);
  }
}

async function prepareOwnership() {
  const domain = byId('ownership-domain').value.trim();
  const method = byId('ownership-method').value;
  const outputDir = form.elements.namedItem('outputDir').value.trim();
  if (!domain || !outputDir) {
    renderOwnershipStatus(t('scope.ownershipNeedsFields'));
    return;
  }
  try {
    const res = await api('/api/ownership/prepare', { method: 'POST', body: { domain, method } });
    const data = await res.json();
    ownershipChallenge = { domain: data.domain, method: data.method, token: data.token };
    byId('ownership-instructions-text').textContent = data.instructions;
    byId('ownership-token').value = data.token;
    byId('ownership-instructions').hidden = false;
    byId('ownership-verify-btn').disabled = false;
    renderOwnershipStatus(t('scope.ownershipPrepared'));
  } catch (error) {
    renderOwnershipStatus(errorText(error));
  }
}

async function verifyOwnership() {
  if (!ownershipChallenge) return;
  const outputDir = form.elements.namedItem('outputDir').value.trim();
  if (!outputDir) {
    renderOwnershipStatus(t('scope.ownershipNeedsFields'));
    return;
  }
  try {
    const res = await api('/api/ownership/verify', {
      method: 'POST',
      body: {
        outputDir,
        domain: ownershipChallenge.domain,
        method: ownershipChallenge.method,
        token: ownershipChallenge.token,
      },
    });
    const data = await res.json();
    const proof = data.ownership;
    renderOwnershipStatus(
      t('scope.ownershipVerified', {
        domain: proof.domain,
        expires: formatTime(proof.expiresAt),
      }) + ` (${proof.method}, hash ${proof.tokenHashPrefix || (proof.tokenHash || '').slice(0, 12)})`,
    );
  } catch (error) {
    renderOwnershipStatus(errorText(error));
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy) return;
  setBusy(true, 'validate');
  try {
    await ensureAccountSealed();
    const payload = collectScope();
    const res = await api('/api/jobs/draft', { method: 'POST', body: payload });
    const data = await res.json();
    draftJob = data.job;
    currentJobId = null;
    lastPayload = null;
    renderedJobId = null;
    fixPrompts = null;
    manualEdits.clear();
    sessionStorage.removeItem(JOB_KEY);
    stopPolling();
    hideJobViews();
    renderPlan(draftJob);
    setNoticeKey('scope.passed', undefined, false);
    switchTab('plan');
    byId('plan-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
  }
});

byId('reset-btn').addEventListener('click', () => {
  form.reset();
  syncLocalizedDefaults(true);
  ownershipChallenge = null;
  sealedAccount = null;
  renderSealedAccount();
  byId('ownership-instructions').hidden = true;
  renderOwnershipStatus('');
  updateLoginWarning();
  draftJob = null;
  byId('plan-card').hidden = true;
  byId('plan-empty').hidden = false;
  setNoticeKey('scope.resetNotice', undefined, false);
  refreshControlState();
});

byId('discard-btn').addEventListener('click', () => {
  if (busy) return;
  draftJob = null;
  byId('plan-card').hidden = true;
  byId('plan-empty').hidden = false;
  setNoticeKey('plan.discardedNotice', undefined, false);
  refreshControlState();
});

byId('approve-btn').addEventListener('click', async () => {
  if (busy || !draftJob) return;
  setBusy(true, 'approve');
  try {
    const jobId = draftJob.id;
    const res = await api(`/api/jobs/${jobId}/approve`, { method: 'POST' });
    const payload = await res.json();
    draftJob = null;
    currentJobId = jobId;
    lastPayload = payload;
    sessionStorage.setItem(JOB_KEY, jobId);
    byId('plan-state').textContent = t('plan.approved');
    byId('plan-card').hidden = true;
    byId('plan-empty').hidden = false;
    renderPayload(payload);
    switchTab('results');
    setNoticeKey('plan.approvedNotice', undefined, false);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
    if (currentJobId) schedulePoll();
  }
});

byId('stop-btn').addEventListener('click', async () => {
  if (busy || !currentJobId) return;
  setBusy(true, 'stop');
  try {
    const res = await api(`/api/jobs/${currentJobId}/stop`, { method: 'POST' });
    const payload = await res.json();
    lastPayload = payload;
    renderPayload(payload);
    setNoticeKey('job.stopSent', undefined, false);
    stopPolling();
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
    if (currentJobId) schedulePoll();
  }
});

byId('resume-btn').addEventListener('click', async () => {
  if (busy || !currentJobId) return;
  setBusy(true, 'resume');
  try {
    const res = await api(`/api/jobs/${currentJobId}/resume`, { method: 'POST' });
    const payload = await res.json();
    lastPayload = payload;
    renderPayload(payload);
    setNoticeKey('job.resumed', undefined, false);
  } catch (error) {
    showError(error);
  } finally {
    setBusy(false);
    if (currentJobId) schedulePoll();
  }
});

byId('load-fix-prompts-btn').addEventListener('click', () => loadFixPrompts(true));

for (const button of document.querySelectorAll('[data-artifact]')) {
  button.addEventListener('click', () => {
    const fileName = button.getAttribute('data-artifact');
    if (fileName) downloadArtifact(fileName);
  });
}

manualList.addEventListener('input', syncManualDraft);
manualList.addEventListener('change', syncManualDraft);
manualList.addEventListener('click', (event) => {
  const target = event.target instanceof Element ? event.target.closest('[data-save-manual]') : null;
  if (!target) return;
  const card = target.closest('.manual-card');
  if (!card) return;
  saveManualCard(target.getAttribute('data-save-manual'), card);
});

form.elements.namedItem('allowLoginBurst').addEventListener('change', updateLoginWarning);
byId('seal-account-btn').addEventListener('click', async () => {
  if (busy) return;
  try {
    sealedAccount = null;
    renderSealedAccount();
    await sealAccountFromForm();
  } catch (error) {
    showError(error);
  }
});
byId('ownership-prepare-btn').addEventListener('click', prepareOwnership);
byId('ownership-verify-btn').addEventListener('click', verifyOwnership);

const scheduleFrequency = byId('schedule-frequency');
if (scheduleFrequency) scheduleFrequency.addEventListener('change', updateScheduleFrequencyFields);
byId('schedule-refresh-btn').addEventListener('click', () => {
  if (busy) return;
  setScheduleNoticeRaw('', false);
  void loadSchedules();
});
byId('schedule-create-btn').addEventListener('click', async () => {
  if (busy) return;
  setBusy(true, 'schedule');
  setScheduleNoticeRaw('', false);
  try {
    await ensureAccountSealed();
    const payload = buildSchedulePayload();
    const res = await api('/api/schedules', { method: 'POST', body: payload });
    const data = await res.json();
    setScheduleNoticeKey(
      'schedule.created',
      { name: data.schedule.name, next: formatTime(data.schedule.nextRunAt) },
      false,
    );
    await loadSchedules();
  } catch (error) {
    setScheduleNoticeRaw(errorText(error), true);
  } finally {
    setBusy(false);
  }
});
byId('schedule-tick-btn').addEventListener('click', async () => {
  if (busy) return;
  setBusy(true, 'schedule');
  setScheduleNoticeRaw('', false);
  try {
    const res = await api('/api/schedules/tick', { method: 'POST', body: {} });
    const data = await res.json();
    setScheduleNoticeKey(
      'schedule.ticked',
      { started: (data.started || []).length, skipped: (data.skipped || []).length },
      false,
    );
    await loadSchedules();
  } catch (error) {
    setScheduleNoticeRaw(errorText(error), true);
  } finally {
    setBusy(false);
  }
});

const tabList = document.querySelector('.tabs');
if (tabList) {
  tabList.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-tab]') : null;
    if (!target) return;
    switchTab(target.getAttribute('data-tab'));
  });
  tabList.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = TAB_NAMES.indexOf(currentTab);
    let nextIndex = index;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % TAB_NAMES.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + TAB_NAMES.length) % TAB_NAMES.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = TAB_NAMES.length - 1;
    const nextName = TAB_NAMES[nextIndex];
    switchTab(nextName);
    const nextButton = byId(`tab-btn-${nextName}`);
    if (nextButton) nextButton.focus();
  });
}

const themeToggle = byId('theme-toggle');
if (themeToggle) {
  themeToggle.addEventListener('click', () => {
    if (!window.PentestTheme) return;
    window.PentestTheme.toggle();
    updateThemeControl();
  });
}

const languageSwitcher = document.querySelector('.lang-switcher');
if (languageSwitcher) {
  languageSwitcher.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-lang]') : null;
    if (!target) return;
    setLanguage(target.getAttribute('data-lang'));
  });
  languageSwitcher.addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return;
    event.preventDefault();
    const index = LANGUAGES.indexOf(currentLanguage);
    const step = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? 1 : -1;
    const next = LANGUAGES[(index + step + LANGUAGES.length) % LANGUAGES.length];
    setLanguage(next);
    const nextButton = languageSwitcher.querySelector(`[data-lang="${next}"]`);
    if (nextButton) nextButton.focus();
  });
}

async function init() {
  applyStaticTranslations();
  updateLoginWarning();
  updateScheduleFrequencyFields();
  refreshControlState();
  if (!APP_TOKEN) {
    setNoticeKey('errors.tokenMissing', undefined, true);
    return;
  }
  void loadSchedules();
  const saved = sessionStorage.getItem(JOB_KEY);
  if (!saved) return;
  currentJobId = saved;
  try {
    const res = await api(`/api/jobs/${saved}`);
    const payload = await res.json();
    lastPayload = payload;
    renderPayload(payload);
    switchTab('results');
    if (payload.job.status === 'running') schedulePoll();
  } catch (error) {
    currentJobId = null;
    lastPayload = null;
    sessionStorage.removeItem(JOB_KEY);
    if (error.status !== 404) {
      noticeState = { level: 'error', key: 'errors.restoreFailed', error };
      renderNotice();
    }
  }
}

init();
