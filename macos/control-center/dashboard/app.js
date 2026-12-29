'use strict';

const $ = (id) => document.getElementById(id);
const tabSessionKey = 'mac-protection-session';
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const timeFormat = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'});
const clockFormat = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit', hourCycle: 'h23'});
const shortTimeFormat = clockFormat;
const dayFormat = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric'});
const monthFormat = new Intl.DateTimeFormat(undefined, {month: 'short', year: 'numeric'});
const dateFormat = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'});
const sourceDateFormat = new Intl.DateTimeFormat(undefined, {year: 'numeric', month: 'short', day: 'numeric'});
const numberFormat = new Intl.NumberFormat();
const compactFormat = new Intl.NumberFormat(undefined, {notation: 'compact', maximumFractionDigits: 1});
const decimalFormat = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
const pageSize = 10;

// Each machine state maps to a word and one of the design system's states (colour means state, never decoration).
const stateLabels = {
  active: ['Active', 'protected'], admin_required: ['Needs admin', 'reduced'], allowed: ['Allowed', 'neutral'], blocked: ['Blocked', 'neutral'],
  degraded: ['Needs attention', 'reduced'], disabled: ['Off', 'reduced'], down: ['Off', 'unprotected'],
  enabled: ['On', 'protected'], failed: ['Failed', 'unprotected'], fresh: ['Current', 'protected'],
  healthy: ['Working', 'protected'], installed: ['Installed', 'protected'], maintenance_blocked: ['Deferred', 'reduced'], observed: ['Seen', 'neutral'],
  offline: ['Off', 'unprotected'], ok: ['OK', 'protected'], paused: ['Paused', 'reduced'],
  pending: ['Pending', 'reduced'], ready: ['Ready', 'protected'], restart_required: ['Needs restart', 'reduced'], stale: ['Stale', 'reduced'],
  unavailable: ['Unavailable', 'neutral'], unknown: ['Unknown', 'neutral'], definitions_pending: ['Definitions needed', 'reduced'],
  scan_running: ['Scanning', 'neutral'],
};
const routeTitles = {overview: 'Home', learning: 'Tests', activity: 'History', rules: 'Rules', checks: 'Protection'};
const sectionRoutes = {
  domain: 'rules', exceptions: 'rules', 'manual-rules': 'rules',
  'insight-trackers': 'activity', 'proxy-performance': 'checks',
  'proxy-check': 'checks', 'feed-check': 'checks', 'canary-check': 'checks',
  'maintenance-check': 'checks', 'security-section': 'checks', 'scanner-section': 'checks', evaluations: 'learning', 'fingerprint-lab': 'learning', 'input-shaper': 'learning', exposure: 'overview',
};
const scanResults = {
  clean: 'No known threats found in this scan',
  flagged: 'Threat detected',
  limit_exceeded: 'Scan incomplete',
  canceled: 'File selection canceled',
  failed: 'Could not complete the operation',
  blocked: 'Operation unavailable',
  updated: 'Definitions checked',
  interrupted: 'Operation interrupted',
};
const scanPhaseLabels = {
  selecting: 'Choose a file in the Mac picker',
  scanning: 'Scanning the selected file',
  updating: 'Checking for definition updates',
};
const attentionGroups = [
  ['proxies', 'Proxy', 'proxy-check'],
  ['maintenance', 'Mac maintenance', 'maintenance-check'],
  ['canaries', 'Decoy alarms', 'canary-check'],
  ['filters', 'Block lists', 'feed-check'],
  ['security', 'Mac security settings', 'security-section'],
];
const attentionStates = new Set([
  'admin_required', 'degraded', 'disabled', 'down', 'failed', 'maintenance_blocked',
  'offline', 'restart_required', 'stale', 'unavailable', 'unknown',
]);
const nightlySteps = {
  record_labels: 'Record public list changes',
  metrics: 'Weekly numbers',
  domain_nightly: 'Score new domains for malware',
  browser_nightly: 'Learn from Chrome',
};
const timingLabels = {
  'dns question': 'Name lookup', 'tls clienthello': 'Start of an encrypted connection', 'tls failed client': 'Failed encrypted connection',
  'upstream connect': 'Connection to a server', 'http admission': 'Plain web request', 'policy reload': 'Rule reload',
  'ledger transaction': 'Activity write', 'ledger batch to commit': 'Activity batch write',
};
const needsAttention = (item, group) => attentionStates.has(item.state) || (group === 'maintenance' && item.state === 'pending');
const records = new Map();
let status = null;
let overview = null;
let learning = null;
let performance = null;
let events = null;
let eventPage = 0;
let exactActivityHost = false;
let refreshPromise = null;
let summaryRequest = null;
let trackerRequest = null;
let performanceRequest = null;
let exposureRequest = null;
let evaluationRequest = null;
let sessionToken = null;
let lookupController = null;
let lookupResult = null;
let lookupContext = null;
let actionRequest = null;
let submitting = false;
let authExpired = false;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function date(value) {
  if (!value) return null;
  const normalized = typeof value === 'number' && value < 1e12 ? value * 1000 : value;
  const parsed = new Date(normalized);
  return Number.isFinite(parsed.getTime()) ? parsed : null;
}

function formattedDate(value, formatter = dateFormat) {
  const parsed = date(typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? value + 'T12:00:00' : value);
  return parsed ? formatter.format(parsed) : '';
}

function relative(value) {
  const parsed = date(value);
  if (!parsed) return '';
  const seconds = (Date.now() - parsed.getTime()) / 1000;
  if (seconds < 45) return 'just now';
  if (seconds < 3600) return Math.round(seconds / 60) + ' min ago';
  if (seconds < 86400) return Math.round(seconds / 3600) + ' h ago';
  return dayFormat.format(parsed);
}

function timeElement(value, formatter, dayOnly) {
  const parsed = date(value);
  if (!parsed) return element('span', '—');
  const sameDay = parsed.toDateString() === new Date().toDateString();
  const time = element('time', dayOnly ? (sameDay ? 'Today' : dayFormat.format(parsed)) : formatter.format(parsed));
  time.dateTime = parsed.toISOString();
  time.title = dayOnly ? dayFormat.format(parsed) : dateFormat.format(parsed);
  if (dayOnly || sameDay) return time;
  const dayAndTime = element('span', null, 'event-time');
  dayAndTime.append(element('span', dayFormat.format(parsed), 'event-day'), time);
  return dayAndTime;
}

function stateWord(word, state, hollow = false) {
  const node = element('span', null, 'state');
  node.dataset.state = state || 'neutral';
  const dot = element('span', null, hollow ? 'dot hollow' : 'dot');
  dot.setAttribute('aria-hidden', 'true');
  node.append(dot, element('span', word));
  return node;
}

function badge(state) {
  const [label, kind] = Object.hasOwn(stateLabels, state) ? stateLabels[state] : stateLabels.unknown;
  return stateWord(label, kind, kind === 'neutral');
}

function notice(id, message, isError = false) {
  const node = $(id);
  node.textContent = message;
  node.hidden = !message;
  node.classList.toggle('error', isError);
}

function formatCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? numberFormat.format(value) : '—';
}

function countOrCompact(value) {
  if (!Number.isSafeInteger(value) || value < 0) return '—';
  return value >= 10000 ? compactFormat.format(value) : numberFormat.format(value);
}

function plural(value, one, many) {
  return formatCount(value) + ' ' + (value === 1 ? one : many);
}

function changed(key, value) {
  const signature = JSON.stringify(value ?? null);
  if (records.get(key) === signature) return false;
  records.set(key, signature);
  return true;
}

// ---------- Routing ----------

function renderRoute(moveFocus = false) {
  if ($('dashboard').hidden) return;
  const fragment = window.location.hash.slice(1);
  const route = Object.hasOwn(routeTitles, fragment) ? fragment : (Object.hasOwn(sectionRoutes, fragment) ? sectionRoutes[fragment] : 'overview');
  const trackers = fragment === 'insight-trackers';
  const enteringTrackers = trackers && $('insight-trackers').hidden;
  const enteringTiming = (route === 'checks' && $('checks').hidden) || (route === 'learning' && $('learning').hidden);
  for (const id of Object.keys(routeTitles)) $(id).hidden = id !== route;
  $('activity-recent').hidden = trackers;
  $('insight-trackers').hidden = !trackers;
  for (const tab of [$('tab-recent'), $('tab-trackers')]) {
    if ((tab.id === 'tab-trackers') === trackers) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  for (const tab of $('dashboard-nav').querySelectorAll('a')) {
    if (tab.hash === '#' + route) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  $('page-title').textContent = routeTitles[route];
  document.title = routeTitles[route] + ' · Flypaper';
  if (enteringTrackers) void refreshTracker();
  if (route === 'overview') void refreshExposure();
  if (enteringTiming) void refreshPerformance();
  if (route === 'learning') void refreshEvaluations();
  if (!moveFocus) return;
  const section = Object.hasOwn(sectionRoutes, fragment) ? $(fragment) : null;
  for (let parent = section?.parentElement; parent; parent = parent.parentElement) {
    if (parent.tagName === 'DETAILS') parent.open = true;
  }
  const target = section && !section.hidden ? (section.querySelector('[tabindex="-1"]') || $('page-title')) : $('page-title');
  target.focus({preventScroll: true});
  if (section && !section.hidden && route !== 'activity') section.scrollIntoView({block: 'start'});
  else window.scrollTo(0, 0);
}

function navigate(fragment) {
  if (window.location.hash !== '#' + fragment) window.history.pushState(null, '', '#' + fragment);
  renderRoute(true);
}

// ---------- Session ----------

function retainSession(token) {
  sessionToken = token;
  try {
    if (token) window.sessionStorage.setItem(tabSessionKey, token);
    else window.sessionStorage.removeItem(tabSessionKey);
  } catch {
    // The current page can keep its session when browser storage is disabled.
  }
}

function expiredSession() {
  const hadDashboard = !$('dashboard').hidden;
  authExpired = true;
  retainSession(null);
  status = null;
  overview = null;
  learning = null;
  performance = null;
  events = null;
  exactActivityHost = false;
  records.clear();
  window.EGMonitor.clear();
  $('exposure-content').replaceChildren();
  $('exposure-period').textContent = '';
  $('followers-period').textContent = '';
  clearLookup();
  clearEventContext();
  for (const id of ['activity-rows', 'attention-list', 'proxies', 'canaries', 'filters', 'maintenance', 'security',
    'temporary-allows', 'manual-blocks', 'today-reasons', 'today-apps', 'followers-list', 'hero-art', 'loop-overview', 'loop-full', 'browser-facts',
    'lead-content', 'nightly-steps', 'cost-content']) {
    $(id).replaceChildren();
  }
  $('dashboard').hidden = true;
  $('dashboard-nav').hidden = true;
  $('refresh').hidden = true;
  $('snapshot').hidden = true;
  $('confirm').close();
  $('scanner-job').replaceChildren();
  $('tracker-content').replaceChildren();
  $('performance-content').replaceChildren();
  $('tracker-period').textContent = '';
  $('performance-period').textContent = '';
  $('return-to-insights').hidden = true;
  notice('scanner-action-status', '');
  for (const id of ['hostname', 'activity-host', 'quick-hostname']) $(id).value = '';
  $('page-title').textContent = 'Open Flypaper';
  document.title = 'Flypaper';
  notice('notification', '');
  notice('connection', 'Open Mac Protection.command in Finder to start a new session. The dashboard opens in Chrome.');
  if (hadDashboard) $('page-title').focus();
}

async function api(path, options = {}) {
  if (!path.startsWith('/api/')) throw new Error('The dashboard only connects to its local service.');
  const authorization = sessionToken && path !== '/api/session' ? {Authorization: 'Bearer ' + sessionToken} : {};
  let response;
  try {
    response = await fetch(path, {
      cache: 'no-store',
      signal: options.signal || AbortSignal.timeout(20000),
      ...options,
      credentials: 'omit',
      redirect: 'error',
      headers: {'Accept': 'application/json', 'X-Mac-Guard': '1', ...options.headers, ...authorization},
    });
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    throw new Error('The local protection service could not be reached. Try again.');
  }
  if (response.status === 401) {
    expiredSession();
    throw new Error('Open the Mac Protection launcher to sign in again.');
  }
  const isJSON = response.headers.get('content-type')?.includes('application/json');
  const body = isJSON ? await response.json().catch(() => null) : null;
  if (!response.ok || !body) {
    const supplied = typeof body?.message === 'string' ? body.message : body?.error;
    throw new Error(typeof supplied === 'string' && supplied.length < 500 ? supplied : 'The local service could not complete that request.');
  }
  return body;
}

function durationOptions(values) {
  return Array.isArray(values) ? values.filter((value) => Number.isInteger(value) && value > 0 && value <= 60) : [];
}

function writable() {
  return Boolean(status && typeof status.csrf_token === 'string' && status.csrf_token);
}

// ---------- Overall status ----------

function layerList() {
  return Array.isArray(overview?.layers) ? overview.layers.filter((layer) => layer && typeof layer.name === 'string').map((layer) => {
    const value = {...layer};
    if (layer.stale && layer.state === 'protected') Object.assign(value, {state: 'reduced', word: 'Stale'});
    value.detail = {
      'Answering every lookup on this Mac': 'Name lookups on this Mac are filtered',
      "The Mac's resolver check is filtered": 'Name lookups on this Mac are filtered',
      'System proxy and local capture both on': 'Apps and browsers on this Mac',
      'System proxy on': 'Apps that use the system proxy',
    }[value.detail] || value.detail;
    value.name = {companion: 'Chrome extension', proxy: 'Connection filter'}[layer.id] || value.name;
    if (value.role === "Every app's connections") value.role = 'Connections from apps that use it';
    return value;
  }) : [];
}

function renderOverall() {
  const protection = status?.protection || {};
  const layers = layerList();
  let state = 'neutral';
  let word = 'Checking…';
  let fact = 'Reading each part of the protection.';
  // Unknown or stale coverage cannot establish full protection.
  const weak = layers.filter((layer) => layer.state === 'reduced' || layer.state === 'unprotected');
  const down = layers.filter((layer) => layer.state === 'unprotected');
  const unchecked = layers.filter((layer) => layer.state === 'neutral');
  // While the VPN blocks everything, say so first: the other layers cannot be judged until it lets traffic out.
  const blocking = layers.find((layer) => layer.blocking);
  const chosenOff = layers.some((layer) => layer.state === 'chosen');
  if (blocking) {
    state = 'reduced';
    word = blocking.headline;
    fact = blocking.detail;
  } else if (protection.state === 'paused') {
    state = 'reduced';
    word = 'Paused';
    fact = 'Ads and trackers can load until the pause ends.';
  } else if (layers.length) {
    if (down.length) {
      state = 'unprotected';
      word = 'Unprotected';
    } else if (weak.length) {
      state = 'reduced';
      word = 'Reduced';
    } else if (unchecked.length) {
      state = layers.some((layer) => layer.state === 'protected') ? 'reduced' : 'neutral';
      word = state === 'reduced' ? 'Partly checked' : 'Not checked';
    } else {
      state = 'protected';
      word = 'Protected';
    }
    const first = down[0] || weak[0];
    if (first?.id === 'companion' && Number.isSafeInteger(first.profiles) && first.profiles > 0) {
      fact = 'The Chrome extension is missing in ' + (first.profiles - first.covered) + ' of ' + first.profiles + ' Chrome profiles you use.';
      if (weak.length > 1) fact += ' ' + (weak.length - 1) + ' more ' + (weak.length === 2 ? 'part needs' : 'parts need') + ' a look below.';
    } else if (first) {
      fact = first.name + ': ' + (first.detail || first.word || 'needs a look').replace(/^./, (c) => c.toLowerCase()).replace(/\.$/, '') + '.';
      if (weak.length > 1) fact += ' ' + (weak.length - 1) + ' more ' + (weak.length === 2 ? 'part needs' : 'parts need') + ' a look below.';
    } else if (unchecked.length) {
      const on = layers.filter((layer) => layer.state === 'protected').map((layer) => layer.id === 'dns' || layer.id === 'vpn' ? layer.name : layer.name.replace(/^./, (c) => c.toLowerCase()));
      fact = (on.length ? on.join(' and ').replace(/^./, (c) => c.toUpperCase()) + (on.length === 1 ? ' is on. ' : ' are on. ') : '') +
        'The ' + unchecked[0].name.toLowerCase() + ' has not been checked.' +
        (chosenOff ? ' The DNS filter is off by your choice.' : '');
    } else if (chosenOff) {
      fact = 'The DNS filter is off by your choice. Everything else is on.';
    } else {
      fact = 'Every part that was checked is on.';
    }
  } else if (protection.state === 'degraded') {
    state = 'reduced';
    word = 'Needs attention';
    fact = protection.message || 'A proxy or block list needs attention.';
  } else if (protection.state === 'active') {
    state = 'reduced';
    word = 'Proxy active';
    fact = 'The proxy is applying rules. The rest has not been checked.';
  }
  const block = $('status-block');
  block.dataset.state = state;
  block.querySelector('.dot').className = state === 'neutral' ? 'dot hollow' : 'dot';
  $('status-word').textContent = word;
  $('status-fact').textContent = fact;
  const expires = formattedDate(protection.pause_expires_at, clockFormat);
  $('protection-expiry').hidden = !expires;
  $('protection-expiry').textContent = expires ? 'Ad blocking resumes on its own at ' + expires + '.' : '';
}

function renderStatus() {
  const wasHidden = $('dashboard').hidden;
  $('dashboard').hidden = false;
  $('dashboard-nav').hidden = false;
  $('snapshot').hidden = false;
  $('refresh').hidden = false;
  const state = status?.protection?.state;
  const controls = writable() ? status.controls || {} : {};
  $('pause').hidden = state !== 'active' || !durationOptions(controls.pause_minutes).length;
  $('resume').hidden = controls.resume !== true;
  $('refresh-filters').hidden = controls.refresh_filters !== true;
  renderOverall();
  renderLookupActions();
  renderAttention();
  renderShaper();
  for (const id of ['proxies', 'canaries', 'filters', 'maintenance', 'security']) {
    renderChecks(id, status?.[id]);
  }
  $('canary-note').hidden = !status?.canaries?.some((item) => item.alert_count_includes_setup_tests === true);
  $('security-section').hidden = !Array.isArray(status?.security) || !status.security.length;
  $('exceptions').hidden = !Array.isArray(status?.temporary_allows);
  $('manual-rules').hidden = !Array.isArray(status?.manual_blocks);
  renderRules('temporary-allows', status?.temporary_allows, controls.remove_allow === true, 'remove_allow', 'No temporary allows right now.');
  renderRules('manual-blocks', status?.manual_blocks, controls.unblock === true, 'unblock', 'You have not blocked any domains.');
  renderScanner();
  if (wasHidden) renderRoute(Boolean(window.location.hash));
}

// ---------- Protection: one tile per part ----------

function wall(layer) {
  const item = element('li', null, 'wall');
  item.dataset.state = ['protected', 'reduced', 'unprotected'].includes(layer.state) ? layer.state : 'neutral';
  const text = element('div', null, 'wall-text');
  const head = element('div', null, 'wall-head');
  head.append(element('span', layer.name, 'wall-name'), element('span', layer.word || 'Unknown', 'wall-word'));
  text.append(head);
  const value = typeof layer.value === 'number' ? countOrCompact(layer.value) : (typeof layer.value === 'string' ? layer.value : null);
  if (value) {
    text.append(element('span', value, 'wall-value'));
    if (layer.value_label) text.append(element('span', layer.value_label, 'wall-label'));
  }
  let detail = (layer.detail || '').replace(/\.$/, '');
  if (layer.id === 'companion' && layer.stale && layer.checked_at) detail += (detail ? ' · ' : '') + 'checked ' + relative(layer.checked_at);
  if (layer.id === 'dns' && layer.lists_at && layer.state === 'protected') detail += ' · lists updated ' + relative(layer.lists_at);
  if (detail) text.append(element('span', detail, 'wall-detail'));
  item.append(text);
  item.setAttribute('aria-label', [layer.name, layer.word, value && value + ' ' + (layer.value_label || ''), detail].filter(Boolean).join('. '));
  return item;
}

function renderLayers() {
  const layers = layerList();
  if (!layers.length || !changed('layers', layers)) return;
  $('path-layers').replaceChildren(...layers.map(wall));
}

// ---------- Today ----------

function renderToday() {
  const today = overview?.today;
  if (!changed('today', today ?? null)) return;
  if (!today?.available) {
    $('today-total').textContent = '—';
    $('today-change').textContent = today ? 'Today\'s blocks could not be read from the activity log.' : '';
    $('today-split').textContent = '';
    $('today-reasons').replaceChildren();
    $('today-apps').replaceChildren();
    return;
  }
  $('today-total').textContent = formatCount(today.blocked);
  $('today-change').textContent = Number.isSafeInteger(today.yesterday) ? formatCount(today.yesterday) + ' yesterday' : '';
  const split = today.by_layer || {};
  $('today-split').textContent = formatCount(split.proxy) + ' by the proxy · ' + formatCount(split.dns) + ' by the DNS filter';

  const reasons = Array.isArray(today.reasons) ? today.reasons : [];
  const shown = reasons.filter((row) => ['threats', 'trackers', 'cloaked', 'learned'].includes(row.key) || row.count > 0);
  const total = Math.max(1, today.blocked || 0);
  const rows = shown.map((row) => {
    const item = element('li');
    if (!row.count) item.classList.add('is-zero');
    const detail = row.key === 'learned' && !row.count
      ? 'None yet. Learned rules start in trial before they block.'
      : row.detail + (row.hosts ? ' · ' + plural(row.hosts, 'domain', 'domains') : '');
    const bar = element('span', null, 'share-bar');
    const fill = element('i');
    fill.style.setProperty('--w', Math.max(row.count ? 0.6 : 0, (row.count / total) * 100).toFixed(2) + '%');
    bar.append(fill);
    bar.setAttribute('aria-hidden', 'true');
    item.append(element('span', row.label, 'share-name'), element('span', formatCount(row.count), 'share-count'),
      element('span', detail, 'share-detail'), bar);
    return item;
  });
  if (!today.reasons_known) rows.push(element('li', 'Reasons for each block could not be read just now.', 'share-detail'));
  $('today-reasons').replaceChildren(...rows);

  const apps = Array.isArray(today.apps) ? today.apps.slice(0, 6) : [];
  $('today-apps').replaceChildren(...(apps.length ? apps.map((app) => {
    const item = element('li');
    const name = element('span', app.name, 'app-name');
    name.title = app.name;
    item.append(name, element('span', formatCount(app.count), 'app-count'));
    return item;
  }) : [element('li', 'Nothing blocked yet today.', 'empty-row')]));
}

// ---------- Learning ----------

function sumValues(object) {
  return Object.values(object || {}).reduce((sum, value) => sum + (Number.isFinite(value) ? value : 0), 0);
}

function learningStages(data) {
  const observed = data?.observed || {};
  const seen = sumValues(Object.fromEntries(Object.entries(observed).map(([layer, row]) => [layer, row?.hosts])));
  const labels = data?.labels;
  const steps = data?.nightly?.steps || [];
  const scored = sumValues(data?.scored);
  const trial = Number.isFinite(data?.trial) ? data.trial : 0;
  const on = data?.on?.total || 0;
  const layersOn = data?.on?.by_layer || {};
  const failed = steps.some((step) => step.state === 'failed');
  const modelsBuilt = steps.some((step) => ['domain_nightly', 'browser_nightly'].includes(step.step) && step.state === 'ok');
  return [
    {
      step: 'Watch', name: 'What this Mac contacts', count: seen || null,
      state: seen ? ['Recording', 'protected'] : ['Starting', 'neutral'],
      note: seen ? 'Names seen in the last 7 days, as daily totals per app and site.'
        : 'The proxy, DNS filter and companion start sending daily totals here this week.',
    },
    {
      step: 'Label', name: 'Public list history', count: labels?.changes ?? null,
      state: labels ? ['Recording', 'protected'] : ['Starting', 'neutral'],
      note: labels ? 'Changes across ' + plural(labels.lists, 'list', 'lists') + ', checked nightly' +
        (labels.history_since && labels.watching_since && labels.history_since < labels.watching_since
          ? '; history back to ' + formattedDate(labels.history_since, monthFormat) : '') + '.' : 'Starts with the first nightly run.',
    },
    {
      step: 'Learn', name: 'Names scored', count: scored || null,
      state: failed ? ['Failed', 'unprotected'] : scored || modelsBuilt ? ['Running', 'protected'] : ['Being built', 'neutral'],
      note: 'Models score new names every night at 04:30, never while a page loads.',
    },
    {
      step: 'Trial', name: 'Watched, not blocked', count: trial,
      state: trial ? ['Watching', 'protected'] : ['Empty', 'neutral'],
      note: 'A candidate is logged, not blocked, until it has proved safe.',
    },
    {
      step: 'On', name: 'Learned rules in force', count: on,
      state: data?.kill_switch ? ['Switched off', 'reduced'] : on ? ['In force', 'protected'] : ['None yet', 'neutral'],
      note: on ? 'DNS ' + formatCount(layersOn.dns || 0) + ' · proxy ' + formatCount(layersOn.proxy || 0) + ' · Chrome ' + formatCount(layersOn.browser || 0)
        : 'Switched on one step at a time; any breakage sends a rule back to trial.',
    },
  ];
}

function loopItems(data, full) {
  return learningStages(data).map((stage) => {
    const item = element('li');
    const hasCount = Number.isFinite(stage.count) && stage.count !== null;
    item.append(element('span', hasCount ? countOrCompact(stage.count) : '—', hasCount ? 'loop-count' : 'loop-count none'));
    item.append(element('span', stage.name, 'loop-name'));
    const state = element('span', null, 'loop-state');
    state.dataset.state = stage.state[1];
    const dot = element('span', null, stage.state[1] === 'neutral' ? 'dot hollow' : 'dot');
    dot.setAttribute('aria-hidden', 'true');
    state.append(dot, element('span', stage.state[0]));
    item.append(state);
    if (full) item.append(element('span', stage.note, 'loop-note'));
    item.setAttribute('aria-label', stage.step + ': ' + stage.name + ', ' + (hasCount ? formatCount(stage.count) : 'none') + ', ' + stage.state[0]);
    return item;
  });
}

function learningSummary(data) {
  if (!data) return 'What it has learned could not be read just now.';
  if (data.kill_switch) return 'Learned rules are switched off. Learning keeps recording, but nothing it finds is enforced.';
  const on = data.on?.total || 0;
  const trial = data.trial || 0;
  const next = formattedDate(data.nightly?.next_run, clockFormat);
  if (on) return plural(on, 'learned rule is', 'learned rules are') + ' in force and ' + plural(trial, 'candidate is', 'candidates are') + ' on trial. Next learning run at ' + next + '.';
  const lists = data.labels?.lists;
  const since = formattedDate(data.labels?.watching_since ? data.labels.watching_since + 'T12:00:00' : null, dayFormat);
  const recording = lists ? 'Flypaper is recording how ' + lists + ' public block lists change' + (since ? ' (since ' + since + ')' : '') + ', so it can prove when it finds something first. ' : '';
  return recording + 'Nothing it has learned blocks anything yet' + (trial ? '; ' + plural(trial, 'candidate is', 'candidates are') + ' on trial' : '') + '. Next run at ' + next + '.';
}

function fact(name, value, detail) {
  const item = element('li');
  const empty = value == null;
  item.append(element('span', name, 'fact-name'), element('span', empty ? 'Not reported yet' : formatCount(value), empty ? 'fact-value none' : 'fact-value'));
  if (detail) item.append(element('span', detail, 'fact-detail'));
  return item;
}

function renderLearning() {
  const data = learning;
  if (!changed('learning', data)) return;
  $('better-summary').textContent = learningSummary(data);
  $('loop-overview').replaceChildren(...loopItems(data, false));
  $('loop-full').replaceChildren(...loopItems(data, true));
  $('kill-switch').hidden = !data?.kill_switch;

  const on = data?.on?.total || 0;
  const failed = (data?.nightly?.steps || []).some((step) => step.state === 'failed');
  const head = $('learn-status');
  const [word, state, factText] = !data ? ['Unavailable', 'neutral', 'What it has learned could not be read just now.']
    : failed ? ['Needs a look', 'reduced', 'Last night\'s learning run had a failed step. Protection is unaffected.']
    : on ? ['Learning', 'protected', plural(on, 'learned rule is', 'learned rules are') + ' in force alongside the public lists.']
    : ['Still learning', 'neutral', 'Nothing it has learned blocks anything yet. Every step below has to pass first.'];
  head.dataset.state = state;
  head.querySelector('.dot').className = state === 'neutral' ? 'dot hollow' : 'dot';
  $('learn-word').textContent = word;
  $('learn-fact').textContent = factText;

  const demoted = data?.changes_30d?.demote || 0;
  const signals = (data?.feedback_7d || []).reduce((sum, row) => sum + (row.count || 0), 0);
  const back = $('loop-back');
  back.replaceChildren(
    element('strong', plural(demoted, 'rule', 'rules') + ' rolled back'),
    document.createTextNode(' after breakage in the last 30 days, from ' + plural(signals, 'breakage signal', 'breakage signals') +
      ' this week. When you allow, undo or pause, the rule involved goes back to trial.'));

  const companion = data?.companion || {};
  const browserFacts = [
    fact('Trackers learned from behaviour', companion.learned_trackers, 'Third parties seen following you across sites, blocked in Chrome.'),
    fact('Cookie prompts rejected', companion.consent_rejected,
      Number.isSafeInteger(companion.consent_verified) ? formatCount(companion.consent_verified) + ' confirmed by reading back the site\'s saved choice.' : 'Each one is checked by reading back the site\'s saved choice.'),
    fact('Email links protected', Number.isSafeInteger(companion.email_direct) || Number.isSafeInteger(companion.email_stopped)
      ? (companion.email_direct || 0) + (companion.email_stopped || 0) : null,
      'Opened straight to the real address, or stopped at a click tracker.'),
  ];
  if (!companion.reported) {
    browserFacts.push(element('li', 'The extension reports to this Mac every few minutes while Chrome is open. These fill in after its first report.', 'fact-detail'));
  }
  $('browser-facts').replaceChildren(...browserFacts);

  const lead = data?.lead || {};
  const leadNodes = [];
  if (Number.isFinite(lead.median_days)) {
    const figure = element('p', null, 'lead-figure');
    figure.append(element('span', decimalFormat.format(lead.median_days), 't-display num'), element('span', lead.median_days === 1 ? 'day' : 'days', 't-title'));
    leadNodes.push(figure, element('p', 'Median head start before a public list added the same name.', 'muted'));
    const facts = element('ul', null, 'facts');
    facts.append(fact('Learned rules measured', lead.promoted), fact('Later added by a public list', lead.listed_later), fact('Not on any list yet', lead.not_listed_yet));
    leadNodes.push(facts);
  } else {
    leadNodes.push(element('p', 'Not measured yet', 't-title'));
    leadNodes.push(element('p', 'This counts the days between a learned rule switching on here and a public list adding the same name. It needs rules in force first; the list history being recorded now is the clock it will use.', 'muted'));
  }
  if (Number.isSafeInteger(data?.getting_through)) {
    leadNodes.push(element('p', plural(data.getting_through, 'tracking name', 'tracking names') + ' that no list covers received identifiers this week.', 'muted'));
  }
  $('lead-content').replaceChildren(...leadNodes);

  const nightly = data?.nightly || {};
  const last = formattedDate(nightly.last_run, dateFormat);
  const next = formattedDate(nightly.next_run, clockFormat);
  $('nightly-when').textContent = [last && 'Last ran ' + last, next && 'next at ' + next].filter(Boolean).join(' · ');
  const steps = Array.isArray(nightly.steps) ? nightly.steps : [];
  $('nightly-steps').replaceChildren(...(steps.length ? steps.map((step) => {
    const item = element('li');
    const row = element('div', null, 'row check-row');
    const main = element('div', null, 'main');
    main.append(element('p', nightlySteps[step.step] || step.step, 'row-name'));
    if (step.state === 'ok') main.append(element('p', step.detail.replace(/^ok in /, 'Finished in '), 'row-detail'));
    else if (step.state === 'failed') main.append(element('p', step.detail, 'row-detail'));
    const word = step.state === 'ok' ? stateWord('Done', 'protected') : step.state === 'failed' ? stateWord('Failed', 'unprotected') : stateWord(({pending: 'Not started', waiting: 'Not started', running: 'Running', skipped: 'Skipped', partial: 'Partly done', unavailable: 'Not available'})[step.state] || 'Not recorded', 'neutral', true);
    row.append(main, word);
    item.append(row);
    return item;
  }) : [element('li', 'No learning run recorded yet. The first runs tonight at ' + next + '.', 'empty-row')]));
  $('nightly-steps').classList.add('check-list');
}

function renderCost() {
  const data = performance;
  if (!changed('cost', data)) return;
  if (data?.state !== 'available') {
    $('cost-content').replaceChildren(element('p', data?.state === 'collecting' ? 'Collecting the first timing samples.' : 'This could not be read just now.', 'muted'));
    return;
  }
  const hooks = (Array.isArray(data.timing) ? data.timing : []).filter((row) =>
    ['tls clienthello', 'upstream connect', 'http admission'].includes(row.label) && row.samples > 0 && Number.isFinite(row.p95_upper_ns));
  const worst = hooks.length ? Math.max(...hooks.map((row) => row.p95_upper_ns)) : null;
  const facts = element('ul', null, 'facts');
  if (worst !== null) {
    const item = element('li');
    item.append(element('span', 'Check per connection', 'fact-name'), element('span', 'under ' + formatTiming(worst), 'fact-value'),
      element('span', 'For 95% of connections. The limit is 1 ms. Reaching a server takes about 40 ms.', 'fact-detail'));
    facts.append(item);
  }
  const resources = data.resources || {};
  if (Number.isFinite(resources.peak_rss_bytes)) {
    const item = element('li');
    item.append(element('span', 'Memory used', 'fact-name'), element('span', numberFormat.format(Math.round(resources.peak_rss_bytes / 2 ** 20)) + ' MiB', 'fact-value'),
      element('span', 'The most since it last started.', 'fact-detail'));
    facts.append(item);
  }
  const learningRow = element('li');
  learningRow.append(element('span', 'Learning while you browse', 'fact-name'), element('span', 'None', 'fact-value'),
    element('span', 'It learns overnight. What it learns becomes ordinary rules, which cost no more than any other.', 'fact-detail'));
  facts.append(learningRow);
  $('cost-content').replaceChildren(facts);
}

// ---------- Scanner ----------

function renderScanner() {
  const scanner = status?.scanner;
  $('scanner-section').hidden = scanner?.installed !== true;
  if ($('scanner-section').hidden) return;
  $('scan-file').hidden = !writable() || scanner.can_scan !== true;
  $('update-signatures').hidden = !writable() || scanner.can_update !== true;
  $('scanner-actions').hidden = $('scan-file').hidden && $('update-signatures').hidden;
  if (!changed('scanner', scanner)) return;
  const readiness = scanner.definitions_ready === true ? 'ready' : 'definitions_pending';
  const scannerState = scanner.state === 'running' ? 'scan_running' : readiness;
  $('scanner-badge').replaceChildren(badge(scanner.state === 'unavailable' ? 'unavailable' : scannerState));
  $('scanner-detail').textContent = 'ClamAV checks one file you choose, on this Mac, up to 64 MiB.' +
    (scanner.state === 'needs_definitions' ? ' Update definitions to start scanning.' : '');
  const checked = formattedDate(scanner.definitions_checked_at);
  const modified = formattedDate(scanner.definition_file_modified_at);
  const definitions = [checked && 'Definitions checked ' + checked, modified && 'local copy ' + modified].filter(Boolean).join(' · ');
  $('scanner-definitions').textContent = definitions;
  $('scanner-definitions').hidden = !definitions;
  const job = scanner.job;
  const result = $('scanner-job');
  result.hidden = !job;
  result.replaceChildren();
  if (!job) return;
  result.dataset.result = job.result || '';
  const label = job.state === 'running' ? (scanPhaseLabels[job.phase] || 'Operation in progress') :
    (Object.hasOwn(scanResults, job.result) ? scanResults[job.result] : 'Last operation');
  result.append(element('p', label, 'result-label'));
  if (job.display_name) result.append(element('p', job.display_name, 'item-detail scan-file-name'));
  if (job.detail && !['clean', 'canceled', 'updated'].includes(job.result)) result.append(element('p', job.detail, 'item-detail'));
  if (job.result === 'flagged' && job.signature) result.append(element('p', 'ClamAV match: ' + job.signature, 'item-meta'));
  const finished = formattedDate(job.finished_at);
  if (finished) result.append(element('p', finished, 'item-meta'));
}

// ---------- Attention and checks ----------

function renderAttention() {
  const canary = $('canary-summary');
  const monitorRows = Array.isArray(status?.canaries) ? status.canaries : [];
  const counted = monitorRows.filter((item) => Number.isSafeInteger(item.alerts) && item.alerts >= 0);
  const total = counted.reduce((sum, item) => sum + item.alerts, 0);
  canary.hidden = !total;
  if (total) {
    const label = plural(total, 'decoy alarm', 'decoy alarms') + ' recorded';
    const includesTests = counted.some((item) => item.alert_count_includes_setup_tests === true);
    const detail = includesTests && total > 0 ? 'The total can include setup tests.' : '';
    if (changed('canary-summary', [label, detail])) {
      canary.replaceChildren(element('span', label, 'attention-name'));
      if (detail) canary.append(element('span', detail, 'attention-detail'));
    }
  }
  const list = $('attention-list');
  if (list.contains(document.activeElement)) return;
  const issues = attentionGroups.flatMap(([key, label, section]) => {
    const rows = status?.[key];
    const flagged = Array.isArray(rows) ? rows.filter((item) => item.name !== 'Administrator launcher' && needsAttention(item, key)) : [];
    if (!flagged.length) return [];
    const [first] = flagged;
    const severity = flagged.some((item) => ['down', 'failed', 'offline'].includes(item.state)) ? 'unprotected' : 'reduced';
    const detail = first.name + ' · ' + (stateLabels[first.state]?.[0] || 'Review') +
      (flagged.length > 1 ? ' · ' + (flagged.length - 1) + ' more' : '');
    return [[label, section, detail, severity]];
  });
  if (status?.scanner?.installed === true && status.scanner.definitions_ready !== true && status.scanner.job?.state !== 'running') {
    issues.push(['File scan', 'scanner-section', 'ClamAV definitions need updating', 'reduced']);
  }
  if (!changed('attention', [status !== null, issues])) return;
  if (!issues.length) {
    list.replaceChildren(element('li', status ? 'Nothing needs you. Every check on this Mac is passing.' : 'System checks could not be read.', 'empty-row'));
    return;
  }
  list.replaceChildren(...issues.map(([label, section, detail, severity]) => {
    const row = element('li');
    const link = element('a', null, 'row');
    link.href = '#' + section;
    const dot = element('span', null, 'dot');
    dot.dataset.state = severity;
    dot.setAttribute('aria-hidden', 'true');
    const main = element('span', null, 'main');
    main.append(element('span', label, 'row-name'), element('span', detail, 'row-detail'));
    const chev = element('span', '›', 'chev');
    chev.setAttribute('aria-hidden', 'true');
    link.append(dot, main, chev);
    row.append(link);
    return row;
  }));
}

function renderChecks(id, rows) {
  if (!changed(id, rows)) return;
  const items = Array.isArray(rows) ? rows : [];
  let commonCheckTime = '';
  if (id === 'maintenance') {
    const times = new Set(items.map((item) => formattedDate(item.checked_at)).filter(Boolean));
    if (times.size === 1) [commonCheckTime] = times;
    $('maintenance-date').textContent = commonCheckTime ? 'Report checked ' + commonCheckTime : '';
    $('maintenance-date').hidden = !commonCheckTime;
  }
  if (!items.length) {
    $(id).replaceChildren(element('li', id === 'maintenance' ? 'No maintenance report yet.' : 'Nothing reported.', 'empty-row'));
    return;
  }
  const ordered = id === 'maintenance' ? [...items].sort((a, b) => Number(needsAttention(b, id)) - Number(needsAttention(a, id))) : items;
  $(id).replaceChildren(...ordered.map((item) => {
    const li = element('li');
    const row = element('div', null, 'row');
    const details = element('div', null, 'main');
    const entries = Number.isSafeInteger(item.entries) && item.entries >= 0 ? numberFormat.format(item.entries) + ' entries' : '';
    const checked = !commonCheckTime && formattedDate(item.checked_at);
    const published = formattedDate(item.published_at);
    const updated = formattedDate(item.updated_at);
    details.append(element('p', item.name || 'Check', 'row-name'));
    const launcher = id === 'maintenance' && item.name === 'Administrator launcher' && item.detail?.startsWith('Open in Finder: ');
    if (launcher) {
      const path = element('details', null, 'launcher-detail');
      path.append(element('summary', 'Show Finder path'), element('p', item.detail.slice('Open in Finder: '.length), 'row-detail launcher-path'));
      details.append(path);
    } else if (item.detail) {
      details.append(element('p', item.detail, 'row-detail'));
    }
    const metadata = [entries, checked && 'Checked ' + checked, published && 'Published ' + published, updated && 'Local copy ' + updated].filter(Boolean);
    if (metadata.length) details.append(element('p', metadata.join(' · '), 'row-detail'));
    if (id === 'canaries' && Number.isSafeInteger(item.alerts) && item.alerts >= 0) {
      details.append(element('p', plural(item.alerts, 'notification', 'notifications') + ' recorded', 'row-detail notification-total'));
    }
    row.append(details, badge(item.state));
    li.append(row);
    return li;
  }));
}

function renderRules(id, rows, removable, action, emptyMessage) {
  const list = $(id);
  if (list.contains(document.activeElement)) return;
  const truncated = id === 'manual-blocks' && status?.manual_blocks_truncated === true;
  if (!changed(id, [rows ?? null, removable, truncated])) return;
  if (!Array.isArray(rows) || !rows.length) {
    list.replaceChildren(element('li', emptyMessage, 'empty-row'));
    return;
  }
  const nodes = rows.map((item) => {
    const li = element('li');
    const row = element('div', null, 'row');
    const details = element('div', null, 'main');
    const host = typeof item === 'string' ? item : item.host;
    const expires = formattedDate(item.expires_at, clockFormat);
    const name = element('p', host, 'host row-name');
    name.title = host;
    details.append(name);
    if (expires) details.append(element('p', 'Ends at ' + expires, 'row-detail'));
    row.append(details);
    if (removable) {
      const remove = element('button', 'Remove…', 'btn');
      remove.type = 'button';
      remove.setAttribute('aria-label', (action === 'unblock' ? 'Remove your block for ' : 'Remove temporary allow for ') + host);
      remove.addEventListener('click', () => openAction(action, host));
      row.append(remove);
    }
    li.append(row);
    return li;
  });
  if (truncated) nodes.push(element('li', 'For other domains, check the hostname directly.', 'empty-row'));
  list.replaceChildren(...nodes);
}

// ---------- Activity ----------

function checkEvent(event, fromActivity) {
  $('return-to-activity').hidden = !fromActivity;
  lookupContext = event;
  $('hostname').value = event.host;
  navigate('rules');
  $('hostname').focus();
  void lookup();
}

function eventButton(event, fromActivity) {
  const button = element('button', event.host, 'host host-button');
  button.type = 'button';
  button.title = event.host;
  button.setAttribute('aria-label', 'Check ' + event.host);
  button.addEventListener('click', () => checkEvent(event, fromActivity));
  return button;
}

function setDecision(value) {
  $('activity-decision').value = value;
  for (const button of $('activity-seg').querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button.dataset.value === value));
  }
}

function renderActivity() {
  const search = $('activity-host').value.trim().toLowerCase();
  const decision = $('activity-decision').value;
  const filtered = events?.filter((event) => {
    const host = event.host?.toLowerCase();
    const matchesHost = !search || (exactActivityHost ? host === search : host?.includes(search));
    return (decision === 'all' || event.decision === decision) && matchesHost;
  }) || [];
  $('activity-table').hidden = !filtered.length;
  $('activity-pages').hidden = !filtered.length;
  $('activity-message').hidden = Boolean(filtered.length);
  if (!events) {
    $('activity-summary').textContent = 'Recent decisions could not be loaded.';
    $('activity-message').textContent = 'Refresh to try again.';
    return;
  }
  $('activity-summary').textContent = exactActivityHost
    ? 'This exact site in the recent record. Blocks by name are grouped by day.'
    : events.length
    ? numberFormat.format(events.length) + ' recent connections. Blocks by name are grouped by day.'
    : 'Recent decisions from connections this Mac\'s proxy saw.';
  if (!filtered.length) {
    $('activity-message').textContent = events.length ? 'Nothing recent matches. Clear the search or choose All.' : 'No activity recorded yet.';
    $('activity-rows').replaceChildren();
    return;
  }
  eventPage = Math.min(eventPage, Math.ceil(filtered.length / pageSize) - 1);
  const start = eventPage * pageSize;
  const end = Math.min(start + pageSize, filtered.length);
  $('activity-rows').replaceChildren(...filtered.slice(start, end).map((event) => {
    const row = element('tr');
    const time = element('td', null, 'desktop-column');
    time.append(timeElement(event.at, clockFormat, event.day_only));
    const state = element('td', stateLabels[event.decision]?.[0] || 'Unknown', 'decision-' + (event.decision || 'unknown'));
    const domain = element('td');
    if (event.host) domain.append(eventButton(event, true));
    else domain.textContent = '—';
    const compact = element('div', null, 'mobile-event-meta');
    compact.append(document.createTextNode((event.reason || 'Reason unavailable') + ' · '), timeElement(event.at, clockFormat, event.day_only));
    domain.append(compact);
    const reason = element('td', event.reason || '—', 'desktop-column reason');
    reason.title = event.reason || '';
    row.append(time, state, domain, reason);
    return row;
  }));
  $('activity-range').textContent = (start + 1) + '–' + end + ' of ' + filtered.length;
  $('activity-prev').disabled = !eventPage;
  $('activity-next').disabled = end >= filtered.length;
}

function viewHostActivity(host) {
  $('activity-host').value = host;
  setDecision('all');
  $('return-to-insights').hidden = false;
  exactActivityHost = true;
  resetActivity();
  navigate('activity');
}

// ---------- Tracker owners ----------

function metricGroup(values) {
  const group = element('div', null, 'metric-row');
  group.style.setProperty('--cols', values.length);
  for (const [label, value] of values) {
    const metric = element('div', null, 'metric');
    metric.append(element('span', formatCount(value), 'value t-headline'), element('span', label, 'label'));
    group.append(metric);
  }
  return group;
}

function periodLabel(window) {
  const from = date(window?.from);
  const to = date(window?.to);
  if (!from || !to) return '';
  const sameDay = from.toDateString() === to.toDateString();
  return dateFormat.format(from) + ' – ' + (sameDay ? shortTimeFormat.format(to) : dateFormat.format(to));
}

function trackerOutcome(row) {
  return formatCount(row.blocked) + ' blocked · ' + formatCount(row.allowed) + ' passed';
}

function trackerOwner(row, open) {
  const name = typeof row.owner === 'string' && row.owner ? row.owner : 'Company unknown';
  const item = element('li');
  const details = element('details', null, 'tracker-owner');
  details.dataset.owner = name;
  details.open = open.has(name);
  const summary = element('summary');
  const identity = element('span');
  identity.append(element('span', name, 'tracker-name'), element('span', trackerOutcome(row), 'item-detail'));
  const count = element('span', null, 'tracker-stat');
  count.append(element('strong', formatCount(row.matched)), element('span', row.matched === 1 ? 'match' : 'matches', 'muted'));
  const mark = window.EGCompanies?.markNode({name, domain: row.domains?.[0]?.matched_domain || row.domains?.[0]?.host || ''});
  if (mark) summary.append(mark);
  summary.append(identity, count);
  const domains = element('ul', null, 'tracker-domains');
  for (const domain of Array.isArray(row.domains) ? row.domains : []) {
    if (typeof domain.host !== 'string' || !domain.host) continue;
    const entry = element('li');
    const description = element('div');
    const categories = Array.isArray(domain.categories) ? domain.categories : [];
    const evidence = Array.isArray(domain.evidence) ? domain.evidence : [];
    const match = domain.matched_domain ? 'Matched ' + domain.matched_domain : '';
    description.append(element('span', domain.host, 'host'), element('span', trackerOutcome(domain), 'item-detail'));
    if (categories.length || match || evidence.length) {
      description.append(element('span', [...categories, match, ...evidence].filter(Boolean).join(' · '), 'item-detail'));
    }
    if (domain.reason) description.append(element('span', domain.reason, 'item-detail'));
    const view = element('button', 'History', 'btn');
    view.type = 'button';
    view.setAttribute('aria-label', 'See the history of ' + domain.host);
    view.addEventListener('click', () => viewHostActivity(domain.host));
    entry.append(description, view);
    domains.append(entry);
  }
  details.append(summary, domains.childElementCount ? domains : element('p', 'Domain detail unavailable.', 'insight-empty'));
  item.append(details);
  return item;
}

function renderTrackerSources(sources) {
  const target = $('tracker-method');
  for (const node of target.querySelectorAll('.tracker-source')) node.remove();
  for (const source of sources) {
    const name = typeof source.provider === 'string' ? source.provider : 'Tracker reference';
    const published = formattedDate(source.published_at, sourceDateFormat);
    const freshness = {fresh: 'Current', stale: 'Stale', missing: 'Missing'}[source.state] || 'Freshness unknown';
    const detail = element('p', null, 'tracker-source muted');
    let reference;
    try {
      const url = new URL(source.url);
      if (url.protocol === 'https:' && !url.username && !url.password) {
        reference = element('a', name);
        reference.href = url.href;
        reference.target = '_blank';
        reference.rel = 'noopener noreferrer';
      }
    } catch {
      // A source without a public link can still show its report date.
    }
    detail.append(reference || element('span', name));
    const metadata = [published && 'Published ' + published, freshness];
    if (source.license) metadata.push(source.license);
    detail.append(document.createTextNode(' · ' + metadata.filter(Boolean).join(' · ')));
    target.append(detail);
  }
}

function renderTracker(data) {
  const content = $('tracker-content');
  if (data?.state === 'available' && content.contains(document.activeElement)) return;
  if (!changed('tracker', data)) return;
  const sources = Array.isArray(data?.sources) ? data.sources : [];
  renderTrackerSources(sources);
  const collecting = data?.state === 'collecting';
  const period = periodLabel(data?.window);
  $('tracker-period').textContent = period || (collecting ? 'Taking the first reading' : 'Not available');
  if (data?.state !== 'available' || !data.totals) {
    const message = collecting
      ? 'Companies appear here in a few minutes.'
      : 'This could not be read. Refresh to try again.';
    content.replaceChildren(element('p', message, 'empty-line'));
    return;
  }
  const {totals, coverage} = data;
  const nodes = [metricGroup([['from known trackers', totals.matched], ['blocked', totals.blocked], ['passed', totals.allowed]]),
    element('p', formatCount(totals.events) + ' connections checked. No company is listed for ' + formatCount(totals.unmatched) + '.', 'section-detail')];
  const limits = [];
  if (coverage?.gaps > 0 || coverage?.gaps === true || coverage?.gaps?.length) limits.push('Some time is missing from the record');
  if (coverage?.truncated) limits.push('Only part of the list is shown');
  if (coverage?.overflow_events > 0) limits.push(formatCount(coverage.overflow_events) + ' more than could be recorded');
  if (coverage?.hidden_domains > 0) limits.push(plural(coverage.hidden_domains, 'site', 'sites') + ' left out');
  if (limits.length) nodes.push(element('p', limits.join(' · '), 'section-detail'));
  if (!sources.length || sources.some((source) => source.state === 'missing')) {
    nodes.push(element('p', 'The list of tracking companies is missing.', 'section-detail'));
  } else if (sources.some((source) => source.state === 'stale')) {
    nodes.push(element('p', 'One list of tracking companies is out of date.', 'section-detail'));
  }
  const open = new Set(Array.from(content.querySelectorAll('details[open]'), (detail) => detail.dataset.owner));
  if (Array.isArray(data.owners) && data.owners.length) {
    const owners = element('ul', null, 'insight-list');
    owners.append(...data.owners.map((owner) => trackerOwner(owner, open)));
    nodes.push(owners);
  } else {
    nodes.push(element('p', 'No known tracking company in this period.', 'empty-line'));
  }
  content.replaceChildren(...nodes);
}

// ---------- Exposure: observed decisions, never inferred content transfer ----------

function exposureNumber(value, label, large = false) {
  const node = element('div', null, large ? 'exposure-focal' : 'exposure-stat');
  node.append(element(large ? 'p' : 'strong', formatCount(value), large ? 't-display num' : 'num'), element('p', label, large ? 'focal-label' : 'muted'));
  return node;
}

// The hero's one insect, set in the names of the trackers that were stopped. Its kind is what most of them were for.
const INSECT = [['recording', /replay|recording/i], ['ads', /advert/i], ['tracking', /./]];

function renderFollowers(data) {
  const owners = data?.state === 'available' && Array.isArray(data.owners) ? data.owners : [];
  const hours = Number(data?.window?.requested_hours || $('exposure-hours').value);
  $('followers-period').textContent = data?.state === 'available' ? 'Last ' + (hours === 1 ? 'hour' : hours === 168 ? '7 days' : hours + ' hours') : '';
  const rows = owners.filter((row) => row.owner && row.matched > 0).sort((a, b) => b.matched - a.matched).slice(0, 5);
  $('followers-list').replaceChildren(...(rows.length ? rows.map((row) => {
    const item = element('li', null, 'party');
    const domain = row.domains?.[0]?.matched_domain || row.domains?.[0]?.host || '';
    const mark = window.EGCompanies?.markNode({name: row.owner, domain});
    const stopped = element('span', row.blocked ? formatCount(row.blocked) + ' stopped' : 'None stopped', 'verdict num');
    if (row.blocked) item.dataset.state = 'blocked';
    const words = element('span', null, 'party-words');
    words.append(element('span', row.owner, 'name'));
    if (row.allowed) words.append(element('span', formatCount(row.allowed) + ' got through', 'where num'));
    if (mark) item.append(mark);
    item.append(words, stopped);
    return item;
  }) : [element('li', data?.state === 'available' ? 'No known tracking company in this period.'
    : data?.state === 'collecting' ? 'The first results appear here in a few minutes.' : 'This could not be read. Refresh to try again.', 'empty-row')]));

  const stopped = owners.flatMap((row) => Array.isArray(row.domains) ? row.domains : []).filter((row) => row.blocked > 0).sort((a, b) => b.blocked - a.blocked);
  const kinds = {ads: 0, tracking: 0, recording: 0};
  for (const row of stopped) kinds[INSECT.find(([, pattern]) => pattern.test(row.categories?.join(' ') || 'other'))[0]] += row.blocked;
  const kind = Object.keys(kinds).sort((a, b) => kinds[b] - kinds[a])[0];
  $('hero-art').replaceChildren(...(stopped.length && window.WebBugs
    ? [window.WebBugs.figure(kind, stopped.map((row) => row.matched_domain || row.host).join(' '), {rows: 40, turn: 16})] : []));
}

function renderExposure(data) {
  if (!changed('exposure', data)) return;
  window.EGMonitor.update({exposure: data});
  renderFollowers(data);
  const content = $('exposure-content');
  $('exposure-period').textContent = periodLabel(data?.window) || (data?.state === 'collecting' ? 'Taking the first reading' : 'Not available');
  if (data?.state !== 'available' || !data.totals) {
    const collecting = data?.state === 'collecting';
    content.replaceChildren(element('p', collecting ? 'The first results appear here in a few minutes.' : 'This could not be read. Refresh to try again.', 'empty-line'));
    return;
  }
  const totals = data.totals;
  const grid = element('div', null, 'exposure-grid');
  const summary = element('div', null, 'exposure-summary');
  summary.append(exposureNumber(totals.allowed, 'tracker connections got through', true),
    exposureNumber(totals.blocked, 'tracker connections blocked'), exposureNumber(totals.other, 'other connections'));
  const meter = element('div', null, 'exposure-meter');
  const track = element('div', null, 'meter');
  track.setAttribute('aria-hidden', 'true');
  const matched = Math.max(1, totals.matched || 0);
  for (const [name, value] of [['stopped', totals.blocked], ['passed', totals.allowed]]) {
    const bar = element('i', null, name);
    bar.style.width = Math.max(0, Math.min(100, (Number(value) || 0) / matched * 100)) + '%';
    track.append(bar);
  }
  meter.append(track, element('p', formatCount(totals.matched) + ' tracker connections, of ' + formatCount(totals.events) + ' in all', 'muted caption'));
  summary.append(meter);
  const list = element('div', null, 'exposure-list');
  list.append(element('h3', 'What got through', 'subhead'));
  const rows = (Array.isArray(data.owners) ? data.owners : []).flatMap((owner) => (Array.isArray(owner.domains) ? owner.domains : []).filter((domain) => domain.allowed > 0).map((domain) => ({...domain, owner: owner.owner}))).sort((a, b) => b.allowed - a.allowed || a.host.localeCompare(b.host));
  if (rows.length) {
    const hosts = element('ul');
    for (const row of rows.slice(0, 5)) {
      const item = element('li');
      item.append(eventButton({host: row.host, decision: 'allowed', sample: true, reason: 'Tracker-reference match; inspect current policy'}, false),
        element('span', (row.owner || 'Company unknown') + (row.matched_domain ? ' · ' + row.matched_domain : ''), 'exposure-owner'), element('span', formatCount(row.allowed) + ' passed', 'exposure-count'));
      hosts.append(item);
    }
    list.append(hosts);
  } else {
    list.append(element('p', totals.allowed > 0 ? 'Some got through, but their names were not recorded.' : 'No known tracker got through in this period.', 'empty-line'));
  }
  const inspect = element('a', 'See every company →', 'text-link');
  inspect.href = '#insight-trackers';
  list.append(inspect);
  grid.append(summary, list);
  const notes = [];
  const coverage = data.coverage || {};
  if (coverage.gaps) notes.push('Some time is missing from the record');
  if (coverage.truncated) notes.push('Only part of the list is shown');
  if (coverage.overflow_events) notes.push(formatCount(coverage.overflow_events) + ' more than could be recorded');
  if (data.sources?.some((source) => source.state === 'missing' || source.state === 'stale')) notes.push('The list of tracking companies needs an update');
  if (totals.unmatched > 0) notes.push('No company is listed for ' + formatCount(totals.unmatched) + ' connections');
  content.replaceChildren(grid, ...(notes.length ? [element('p', notes.join(' · '), 'exposure-detail muted caption')] : []));
}

function refreshExposure() {
  const hours = $('exposure-hours').value;
  if (exposureRequest?.hours === hours) return exposureRequest.promise;
  const request = {hours};
  exposureRequest = request;
  request.promise = api('/api/intelligence?' + new URLSearchParams({hours})).catch(() => null).then((data) => {
    if (exposureRequest !== request) return;
    exposureRequest = null;
    if (!authExpired) renderExposure(data);
  });
  return request.promise;
}

// ---------- Evaluation results ----------

function renderEvaluations(data) {
  window.EGFingerprint?.render(data);
  if (!changed('evaluations', data)) return;
  const content = $('evaluations-content');
  const checked = data?.generated_at || data?.checked_at;
  $('evaluations-date').textContent = checked ? 'Run ' + formattedDate(checked) : 'Not run yet';
  if (!data || data.state === 'unavailable' || data.available === false) {
    content.replaceChildren(element('p', 'These checks have not been run on this Mac yet.', 'empty-line'));
    return;
  }
  const summary = data.summary || {};
  const counts = element('div', null, 'eval-summary');
  for (const [key, label] of [['passed', 'passed'], ['failed', 'failed'], ['leaks', 'got through'], ['skipped', 'not tested']]) {
    const value = summary[key] ?? summary[{passed: 'pass', failed: 'fail', skipped: 'not_tested', leaks: 'leak'}[key]];
    if (Number.isSafeInteger(value)) counts.append(element('strong', formatCount(value) + ' ' + label));
  }
  const stale = data.stale === true || data.state === 'stale';
  const result = String(data.status || data.state || '').toUpperCase();
  const headline = stale ? 'These results are out of date' : ({PASS: 'Every check that ran passed', FAIL: 'Checks failed', ATTENTION: 'Something got through', INCOMPLETE: 'Some checks did not finish'}[result] || 'Last results');
  const nodes = [element('p', headline, 'subhead'), counts];
  if (data.mixed_sources) nodes.push(element('p', 'These checks were run on different days. Each shows its own date.', 'muted caption'));
  if (stale) nodes.push(element('p', 'These results are more than 36 hours old.', 'muted caption'));
  const suites = Array.isArray(data.suites) ? data.suites : [];
  for (const suite of suites) {
    const state = String(suite.status || suite.state || 'NOT_TESTED').toUpperCase();
    const row = element('div', null, 'evaluation-row');
    row.dataset.state = state;
    row.append(element('span', suite.name || 'Evaluation'), element('span', stale ? 'Stale' : state === 'LEAK' ? 'Got through' : ({PASS: 'Passed', FAIL: 'Failed', ATTENTION: 'Needs attention', ERROR: 'Error', NOT_TESTED: 'Not tested', INCOMPLETE: 'Incomplete'}[state] || state), 'eval-state'));
    if (suite.detail) row.append(element('p', suite.detail, 'caption'));
    if (suite.checked_at) row.append(element('p', formattedDate(suite.checked_at), 'muted caption'));
    nodes.push(row);
  }
  if (data.detail) nodes.push(element('p', data.detail, 'muted caption'));
  if (!suites.length && !counts.children.length) nodes.push(element('p', 'No checks were recorded in this result.', 'empty-line'));
  content.replaceChildren(...nodes);
}

function refreshEvaluations() {
  if (evaluationRequest) return evaluationRequest;
  evaluationRequest = api('/api/evaluations').catch(() => null).then((data) => {
    evaluationRequest = null;
    if (!authExpired) renderEvaluations(data);
  });
  return evaluationRequest;
}

// ---------- Speed and resources ----------

function formatTiming(value) {
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value < 1000) return decimalFormat.format(value) + ' ns';
  return decimalFormat.format(value / 1000000) + ' ms';
}

function perfLines(pairs) {
  const list = element('ul', null, 'perf-lines');
  for (const [label, value] of pairs) {
    const row = element('li');
    row.append(element('span', label), element('span', value, 'value'));
    list.append(row);
  }
  return list;
}

function trafficChart(data) {
  const points = (Array.isArray(data.points) ? data.points : []).map((point) => ({
    from: date(point.from),
    to: date(point.at),
    rate: point.proxy_connect_per_minute,
    gap: point.break_before,
  })).filter((point) => point.from && point.to && point.to > point.from &&
    Number.isFinite(point.rate) && point.rate >= 0 && !point.gap);
  if (points.length < 2) return element('p', 'Collecting comparable intervals for the last-hour chart.', 'section-detail');
  const from = date(data.window?.from) || points[0].from;
  const to = date(data.window?.to) || points[points.length - 1].to;
  const span = to - from;
  if (span <= 0) return element('p', 'Collecting a time range for the last-hour chart.', 'section-detail');
  const peak = Math.max(...points.map((point) => point.rate));
  const figure = element('figure', null, 'insight-chart');
  const canvas = element('canvas');
  const ratio = window.devicePixelRatio || 1;
  canvas.width = 780 * ratio;
  canvas.height = 96 * ratio;
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', 'Connections per minute over the last hour, peak ' + decimalFormat.format(peak));
  const styles = getComputedStyle(document.documentElement);
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.scale(ratio, ratio);
    const width = 780;
    const baseline = 95;
    const scale = (baseline - 4) / (peak || 1);
    ctx.fillStyle = styles.getPropertyValue('--line').trim();
    ctx.fillRect(0, baseline, width, 1);
    ctx.fillStyle = styles.getPropertyValue('--accent-soft').trim();
    points.forEach((point, index) => {
      const start = Math.max(0, (point.from - from) * width / span);
      const end = Math.min(width, (point.to - from) * width / span);
      if (end <= start) return;
      if (index === points.length - 1) ctx.fillStyle = styles.getPropertyValue('--accent').trim();
      const height = Math.max(1, point.rate * scale);
      ctx.fillRect(start, baseline - height, Math.max(1, end - start - 2), height);
    });
    figure.append(canvas);
  }
  const caption = element('figcaption', null, 'section-detail chart-caption');
  caption.append(element('span', shortTimeFormat.format(from) + ' – ' + shortTimeFormat.format(to)), element('span', 'Peak ' + numberFormat.format(Math.round(peak)) + ' a minute'));
  figure.append(caption);
  const details = element('details', null, 'disclosure chart-samples');
  const intervals = element('dl');
  for (const point of points) {
    intervals.append(element('dt', timeFormat.format(point.from) + ' – ' + timeFormat.format(point.to)), element('dd', decimalFormat.format(point.rate) + ' a minute'));
  }
  details.append(element('summary', 'Recorded intervals'), intervals);
  figure.append(details);
  return figure;
}

function renderPerformance(data) {
  const content = $('performance-content');
  if (data?.state === 'available' && content.contains(document.activeElement)) return;
  if (!changed('performance', data)) return;
  const started = formattedDate(data?.started_at);
  $('performance-period').textContent = started ? 'Since ' + started : 'Since the filter last started.';
  if (data?.state !== 'available' || !data.connections) {
    const collecting = data?.state === 'collecting';
    $('performance-period').textContent = collecting ? 'Collecting measurements' : 'Measurements unavailable';
    content.replaceChildren(element('p', collecting ? 'Measurements appear after the first sample.' : 'This could not be read. Refresh to try again.', 'empty-line'));
    return;
  }
  const {connections, ledger} = data;
  const nodes = [metricGroup([['connections asked for', connections.connect_requests], ['connections opened', connections.upstream_attempts]])];
  if (data.proxy_ready === false) nodes.push(element('p', 'The filter reports it is not ready.', 'section-detail error'));
  const timing = (Array.isArray(data.timing) ? data.timing : []).filter((row) => row.samples > 0).map((row) => [
    (timingLabels[row.label] || (row.label || 'Local operation').replace(/^./, (c) => c.toUpperCase())) + ' · ' + plural(row.samples, 'sample', 'samples'),
    Number.isFinite(row.p95_upper_ns) ? 'under ' + formatTiming(row.p95_upper_ns) : '—',
  ]);
  nodes.push(element('p', 'Time per check, 95% of samples', 'perf-head'));
  if (timing.length) {
    const sampleEvery = data.collection?.sample_every;
    nodes.push(perfLines(timing));
    if (Number.isInteger(sampleEvery)) nodes.push(element('p', 'One name check in ' + sampleEvery + ' is timed.', 'section-detail'));
  } else {
    nodes.push(element('p', 'Collecting timing samples.', 'section-detail'));
  }
  if (ledger) {
    nodes.push(element('p', 'Activity recording', 'perf-head'), perfLines([
      ['Waiting to be written', formatCount(ledger.queue_depth) + ' of ' + formatCount(ledger.queue_capacity)],
      ['Written', formatCount(ledger.committed_writes)],
      ['Dropped', formatCount(ledger.dropped_writes)],
      ['Storage failures', formatCount(ledger.storage_failures)],
    ]));
  }
  nodes.push(element('p', 'Connections a minute', 'perf-head'), trafficChart(data));
  const historyFailures = data.collection?.history_write_failures ?? data.history_write_failures;
  const droppedWindows = data.collection?.domain_windows_dropped ?? data.domain_windows_dropped;
  if (historyFailures > 0 || droppedWindows > 0) {
    const interruptions = [];
    if (historyFailures > 0) interruptions.push('History write failures ' + formatCount(historyFailures));
    if (droppedWindows > 0) interruptions.push('Tracker records lost ' + formatCount(droppedWindows));
    nodes.push(element('p', interruptions.join(' · '), 'section-detail'));
  }
  const resources = data.resources;
  if (resources) {
    nodes.push(element('p', 'Resources', 'perf-head'), perfLines([
      ['Mac load, 1 min', Number.isFinite(resources.host_load_1m) ? decimalFormat.format(resources.host_load_1m) : '—'],
      ['Mac load, 5 min', Number.isFinite(resources.host_load_5m) ? decimalFormat.format(resources.host_load_5m) : '—'],
      ['Processor cores', formatCount(resources.logical_cpus)],
      ['Memory, peak', Number.isFinite(resources.peak_rss_bytes) ? numberFormat.format(Math.round(resources.peak_rss_bytes / 2 ** 20)) + ' MiB' : '—'],
      ['Processor time', Number.isFinite(resources.cpu_user_s) && Number.isFinite(resources.cpu_system_s)
        ? numberFormat.format(Math.round(resources.cpu_user_s + resources.cpu_system_s)) + ' s' : '—'],
    ]));
  }
  content.replaceChildren(...nodes);
}

function refreshTracker() {
  const hours = $('tracker-hours').value;
  if (trackerRequest?.hours === hours) return trackerRequest.promise;
  const request = {hours};
  trackerRequest = request;
  request.promise = api('/api/intelligence?' + new URLSearchParams({hours})).catch(() => null).then((data) => {
    if (trackerRequest !== request) return;
    trackerRequest = null;
    if (!authExpired) renderTracker(data);
  });
  return request.promise;
}

function refreshPerformance() {
  if (performanceRequest) return performanceRequest;
  performanceRequest = api('/api/performance').catch(() => null).then((data) => {
    performanceRequest = null;
    if (authExpired) return;
    performance = data;
    renderPerformance(data);
    renderCost();
  });
  return performanceRequest;
}

function refreshSummaries() {
  if (summaryRequest) return summaryRequest;
  summaryRequest = Promise.allSettled([api('/api/overview'), api('/api/learning')]).then(([board, learned]) => {
    summaryRequest = null;
    if (authExpired) return;
    if (board.status === 'fulfilled') overview = board.value;
    if (learned.status === 'fulfilled') learning = learned.value;
    else if (!learning) learning = null;
    renderOverall();
    renderLayers();
    renderToday();
    renderLearning();
  });
  return summaryRequest;
}

// ---------- Domain lookup ----------

function canChangeRule(action) {
  const controls = writable() ? status.controls || {} : {};
  return action === 'allow' ? durationOptions(controls.allow_minutes).length > 0 : controls[action] === true;
}

function renderLookupActions() {
  $('allow').hidden = !lookupResult?.can_allow || !canChangeRule('allow');
  $('block').hidden = !lookupResult?.can_block || !canChangeRule('block');
  $('unblock').hidden = !lookupResult?.can_unblock || !canChangeRule('unblock');
  $('lookup-actions').hidden = $('allow').hidden && $('block').hidden && $('unblock').hidden;
}

function clearLookup() {
  lookupController?.abort();
  lookupController = null;
  lookupResult = null;
  $('lookup-result').hidden = true;
  $('lookup-result').replaceChildren();
  renderLookupActions();
}

function clearEventContext() {
  lookupContext = null;
  $('event-context').hidden = true;
  $('event-context').replaceChildren();
}

function renderEventContext() {
  const container = $('event-context');
  container.hidden = !lookupContext;
  if (!lookupContext) {
    container.replaceChildren();
    return;
  }
  const label = stateLabels[lookupContext.decision]?.[0] || 'Unknown';
  const when = formattedDate(lookupContext.at, lookupContext.day_only ? dayFormat : dateFormat);
  container.replaceChildren(element('p', lookupContext.sample ? 'Recorded in the proxy sample' : 'Recorded in activity', 'result-label'), element('p', [label, lookupContext.reason, when].filter(Boolean).join(' · ')));
}

async function lookup() {
  const host = $('hostname').value.trim();
  clearLookup();
  renderEventContext();
  const result = $('lookup-result');
  result.hidden = false;
  if (!host || /[\s/:?#@]/.test(host)) {
    result.append(element('p', 'Enter a hostname such as example.com.', 'error'));
    return;
  }
  const controller = new AbortController();
  lookupController = controller;
  result.append(element('p', 'Checking the rules…', 'muted'));
  try {
    const returned = await api('/api/domain?' + new URLSearchParams({host}), {signal: AbortSignal.any([controller.signal, AbortSignal.timeout(20000)])});
    if (lookupController !== controller) return;
    lookupResult = returned;
    const expires = formattedDate(returned.expires_at, clockFormat);
    const title = element('div', null, 'result-heading');
    const blocked = returned.decision === 'blocked';
    title.append(element('span', returned.host || host, 'host'), stateWord(blocked ? 'Blocked' : 'Allowed', 'neutral', !blocked));
    result.replaceChildren(element('p', 'Right now', 'result-label'), title);
    if (returned.reason) result.append(element('p', returned.reason));
    if (expires) result.append(element('p', 'The temporary allow ends at ' + expires + '.', 'muted'));
    const attribution = returned.attribution;
    if (attribution?.owner && ['listed_tracker', 'owner_only'].includes(attribution.classification)) {
      const label = attribution.classification === 'listed_tracker' ? 'Tracker-reference owner' : 'Owner';
      result.append(element('p', label + ' · ' + attribution.owner, 'result-label'));
      if (Array.isArray(attribution.categories) && attribution.categories.length) result.append(element('p', attribution.categories.join(' · '), 'muted'));
      if (attribution.reason) result.append(element('p', attribution.reason, 'muted'));
    }
    renderLookupActions();
  } catch (error) {
    if (lookupController === controller && error.name !== 'AbortError') result.replaceChildren(element('p', error.message, 'error'));
  }
}

// ---------- Refresh ----------

async function refresh(manual = false) {
  if (authExpired || submitting) return;
  if (refreshPromise) return refreshPromise;
  if (manual) $('refresh').disabled = true;
  refreshPromise = (async () => {
    const extras = [];
    if (!$('insight-trackers').hidden) extras.push(refreshTracker());
    if (!$('overview').hidden) extras.push(refreshExposure());
    if (!$('learning').hidden) extras.push(refreshEvaluations());
    if (!$('checks').hidden || !$('learning').hidden) extras.push(refreshPerformance());
    const loaded = await Promise.allSettled([api('/api/status'), api('/api/activity')]);
    if (authExpired) return;
    const [snapshot, activity] = loaded;
    if (snapshot.status === 'fulfilled') {
      status = snapshot.value;
      notice('connection', '');
      const checked = formattedDate(status.checked_at, clockFormat);
      $('checked-at').textContent = checked ? 'Updated ' + checked : 'Status loaded';
    } else {
      status = null;
      $('checked-at').textContent = 'Status unavailable';
      notice('connection', snapshot.reason.message, true);
    }
    renderStatus();
    if (!$('activity-rows').contains(document.activeElement)) {
      const next = activity.status === 'fulfilled' && activity.value.available !== false && Array.isArray(activity.value.events) ? activity.value.events : null;
      if (changed('activity', next)) {
        events = next;
        renderActivity();
        window.EGMonitor.update({events});
      }
    }
    // The summaries read the block lists, which can take a few seconds after they change; ask once the quick
    // status and activity reads are back so they never compete with them.
    if (!$('overview').hidden) extras.push(window.EGMonitor.refreshSelection());
    extras.push(refreshSummaries());
    if (manual) await Promise.allSettled(extras);
  })();
  try {
    await refreshPromise;
  } finally {
    refreshPromise = null;
    $('refresh').disabled = false;
  }
}

// ---------- Input shaping ----------

const shaperStates = {
  shaping: 'On', starting: 'Starting', needs_permission: 'Waiting for Accessibility permission',
  pass_through: 'On, passing input through unchanged', off: 'Off', not_installed: 'Not installed',
};

function renderShaper() {
  const shaper = status?.input_shaper;
  $('shaper-state').textContent = shaper ? shaperStates[shaper.state] || 'Unknown' : 'Unavailable';
  $('shaper-detail').textContent = shaper?.detail || '';
  const action = writable() && shaper ? (shaper.can_disable ? 'input_shaper_off' : shaper.can_enable ? 'input_shaper_on' : null) : null;
  $('shaper-toggle').hidden = !action;
  $('shaper-toggle').textContent = action === 'input_shaper_off' ? 'Turn off' : 'Turn on…';
  $('shaper-toggle').dataset.action = action || '';
}

// ---------- Actions ----------

function actionDetails(action, host) {
  const controls = status.controls || {};
  switch (action) {
    case 'pause':
      return ['Pause ad blocking?', 'Ads and trackers can load through the system proxy until the pause ends.', 'Pause ad blocking', durationOptions(controls.pause_minutes)];
    case 'resume':
      return ['Resume ad blocking?', 'Ends the pause and brings back the ad and tracker rules now.', 'Resume ad blocking'];
    case 'allow':
      return ['Allow this hostname for a while?', host + ' skips its ad or tracker rule until the time runs out. Only this hostname is affected.', 'Allow hostname', durationOptions(controls.allow_minutes)];
    case 'remove_allow':
      return ['Remove this temporary allow?', 'The normal rules apply to ' + host + ' again right away.', 'Remove allow'];
    case 'block':
      return ['Block this domain?', 'The proxy blocks ' + host + ' and its subdomains until you remove the block.', 'Block domain'];
    case 'unblock':
      return ['Remove your block?', 'The proxy checks ' + host + ' against the remaining rules.', 'Remove block'];
    case 'refresh_filters':
      return ['Update block lists now?', 'Checks each list\'s source for a newer version. Lists also update on their own.', 'Update lists'];
    case 'input_shaper_on':
      return ['Turn on input shaping?', 'While Chrome is in use, it gets your pointer at an even 60 times a second, scrolling as plain wheel steps without the glide, and each key up to 60 ms later. macOS asks once for Accessibility permission. ' + (status.input_shaper?.hotkey || 'Control-Option-Command-Period') + ' turns it off at any time.', 'Turn on'];
    case 'input_shaper_off':
      return ['Turn off input shaping?', 'Chrome gets your input exactly as your mouse, trackpad and keyboard send it.', 'Turn off'];
    default:
      return null;
  }
}

function openAction(action, host) {
  if (!writable() || submitting) return;
  const details = actionDetails(action, host);
  if (!details) return;
  const [title, detail, label, options] = details;
  if (options && !options.length) return;
  actionRequest = {action};
  if (host) actionRequest.host = host;
  if (options) {
    $('duration').replaceChildren(...options.map((minutes) => {
      const option = element('option', minutes + ' minutes');
      option.value = minutes;
      return option;
    }));
  }
  $('confirm-title').textContent = title;
  $('confirm-detail').textContent = detail;
  $('confirm-action').textContent = label;
  // Resuming protection is the safe choice, so it takes the filled button; everything else keeps Cancel filled.
  const safe = action === 'resume' || action === 'input_shaper_off';
  $('confirm-action').classList.toggle('primary', safe);
  $('cancel').classList.toggle('primary', !safe);
  $('duration-control').hidden = !options;
  notice('notification', '');
  notice('action-status', '');
  $('confirm').showModal();
}

async function submitAction(event) {
  event.preventDefault();
  if (submitting || !actionRequest) return;
  if (!writable()) {
    notice('action-status', 'Refresh the page before trying again.', true);
    return;
  }
  const payload = {...actionRequest};
  if (!$('duration-control').hidden) payload.minutes = Number($('duration').value);
  submitting = true;
  $('cancel').disabled = true;
  $('confirm-action').disabled = true;
  $('duration').disabled = true;
  notice('action-status', 'Applying the change…');
  try {
    const result = await api('/api/action', {
      method: 'POST',
      signal: AbortSignal.timeout(30000),
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': status.csrf_token},
      body: JSON.stringify(payload),
    });
    $('confirm').close();
    if (payload.action === 'remove_allow') $('exceptions-title').focus();
    if (payload.action === 'unblock' && !$('manual-rules').hidden) $('manual-title').focus();
    if (payload.action === 'resume' || payload.action === 'pause') $('page-title').focus({preventScroll: true});
    if (payload.action === 'allow' || payload.action === 'block') $('hostname').focus({preventScroll: true});
    if (payload.action === 'refresh_filters') $('feed-title').focus({preventScroll: true});
    if (payload.action.startsWith('input_shaper')) $('shaper-title').focus({preventScroll: true});
    notice('notification', result.message || 'Done.');
    if (lookupResult) void lookup();
  } catch (error) {
    if (!authExpired) notice('action-status', error.message, true);
  } finally {
    submitting = false;
    $('cancel').disabled = false;
    $('confirm-action').disabled = false;
    $('duration').disabled = false;
    if (!authExpired) {
      await refreshPromise;
      await refresh();
    }
  }
}

async function scannerAction(action, capability) {
  if (!writable() || submitting || status.scanner?.[capability] !== true) return;
  submitting = true;
  const buttons = [$('scan-file'), $('update-signatures')];
  for (const button of buttons) button.disabled = true;
  notice('scanner-action-status', action === 'scan_file' ? 'Opening the Mac file picker…' : 'Starting a definition update…');
  try {
    await api('/api/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': status.csrf_token},
      body: JSON.stringify({action}),
    });
    if (!authExpired) {
      notice('scanner-action-status', '');
      $('scanner-title').focus({preventScroll: true});
    }
  } catch (error) {
    if (!authExpired) notice('scanner-action-status', error.message, true);
  } finally {
    submitting = false;
    for (const button of buttons) button.disabled = false;
    if (!authExpired) {
      await refreshPromise;
      await refresh();
    }
  }
}

function resetActivity() {
  eventPage = 0;
  renderActivity();
}

// ---------- Wiring ----------

$('refresh').addEventListener('click', () => void refresh(true));
$('quick-lookup').addEventListener('submit', (event) => {
  event.preventDefault();
  clearEventContext();
  $('return-to-activity').hidden = true;
  $('hostname').value = $('quick-hostname').value;
  navigate('rules');
  $('hostname').focus();
  void lookup();
});
$('lookup').addEventListener('submit', (event) => {
  event.preventDefault();
  void lookup();
});
$('hostname').addEventListener('input', () => {
  clearEventContext();
  clearLookup();
});
$('activity-host').addEventListener('input', () => {
  exactActivityHost = false;
  $('return-to-insights').hidden = true;
  resetActivity();
});
$('exposure-hours').addEventListener('change', () => {
  records.delete('exposure');
  window.EGMonitor.update({exposure: undefined});
  $('exposure-period').textContent = 'Reading the selected period…';
  $('exposure-content').replaceChildren(element('p', 'Reading the selected period…', 'empty-line'));
  void refreshExposure();
});
$('tracker-hours').addEventListener('change', () => {
  records.delete('tracker');
  $('tracker-content').replaceChildren();
  $('tracker-period').textContent = 'Reading the selected period…';
  void refreshTracker();
});
$('activity-seg').addEventListener('click', (event) => {
  const button = event.target.closest('button[data-value]');
  if (!button) return;
  setDecision(button.dataset.value);
  resetActivity();
});
$('activity-prev').addEventListener('click', () => { eventPage -= 1; renderActivity(); });
$('activity-next').addEventListener('click', () => { eventPage += 1; renderActivity(); });
$('cancel').addEventListener('click', () => $('confirm').close());
$('shaper-toggle').addEventListener('click', () => { if ($('shaper-toggle').dataset.action) openAction($('shaper-toggle').dataset.action); });
$('confirm').addEventListener('cancel', (event) => {
  if (submitting) event.preventDefault();
});
$('confirm-form').addEventListener('submit', (event) => void submitAction(event));
$('scan-file').addEventListener('click', () => void scannerAction('scan_file', 'can_scan'));
$('update-signatures').addEventListener('click', () => void scannerAction('update_signatures', 'can_update'));
window.addEventListener('hashchange', () => {
  if (tokenPattern.test(window.location.hash.slice(1))) window.location.reload();
  else renderRoute(true);
});
document.addEventListener('click', (event) => {
  const anchor = event.target.closest('a[href^="#"]');
  if (!anchor || event.button !== 0 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const fragment = anchor.hash.slice(1);
  if (!Object.hasOwn(routeTitles, fragment) && !Object.hasOwn(sectionRoutes, fragment)) return;
  event.preventDefault();
  if (anchor.id === 'view-blocked' || anchor.id === 'tab-recent') {
    $('activity-host').value = '';
    if (anchor.id === 'view-blocked') setDecision('blocked');
    exactActivityHost = false;
    $('return-to-insights').hidden = true;
    resetActivity();
  }
  navigate(fragment);
});
for (const id of ['pause', 'resume', 'allow', 'block', 'unblock', 'refresh-filters']) {
  $(id).addEventListener('click', () => {
    const host = ['allow', 'block', 'unblock'].includes(id) ? lookupResult?.host : undefined;
    openAction(id.replaceAll('-', '_'), host);
  });
}

async function initialize() {
  const fragment = window.location.hash.slice(1);
  if (tokenPattern.test(fragment)) {
    window.history.replaceState(null, '', window.location.pathname);
    retainSession(null);
    try {
      const session = await api('/api/session', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token: fragment}),
      });
      if (typeof session.session_token !== 'string' || !tokenPattern.test(session.session_token)) {
        expiredSession();
        return;
      }
      retainSession(session.session_token);
    } catch (error) {
      expiredSession();
      return;
    }
  } else {
    try {
      const saved = window.sessionStorage.getItem(tabSessionKey);
      if (saved && tokenPattern.test(saved)) sessionToken = saved;
    } catch {
      // The launcher can still authenticate a storage-disabled page.
    }
    if (!sessionToken) {
      expiredSession();
      return;
    }
  }
  await refresh();
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') void refresh();
  });
  window.setInterval(() => {
    if (document.visibilityState === 'visible') void refresh();
  }, 20000);
}

window.EGMonitor.attach({api, action: openAction, canChangeRule});
void initialize();
