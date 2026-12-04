'use strict';

// A read-only investigation workspace. Authentication and writes belong to app.js.
window.EGMonitor = (() => {
  const $ = (id) => document.getElementById(id);
  const number = new Intl.NumberFormat();
  const clock = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit'});
  const stamp = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
  const calendar = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric'});
  const state = {events: [], exposure: null, filter: 'all', search: '', host: null, detail: null, request: 0};
  let bridge;
  const node = (tag, text, cls) => {
    const value = document.createElement(tag);
    if (text != null) value.textContent = text;
    if (cls) value.className = cls;
    return value;
  };
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? number.format(value) : '—';
  const time = (value, formatter = stamp) => {
    if (!value) return 'Not recorded';
    const date = new Date(typeof value === 'number' && value < 1e12 ? value * 1000 : value);
    return Number.isFinite(date.getTime()) ? formatter.format(date) : 'Not recorded';
  };
  function destinations() {
    const hosts = new Map();
    for (const event of state.events) {
      if (!event.host) continue;
      const row = hosts.get(event.host) || {host: event.host, recent: 0, passed: 0, blocked: 0};
      row.recent++;
      if (event.decision === 'allowed') row.passed++;
      if (event.decision === 'blocked') row.blocked++;
      if (!row.last || event.at > row.last) {
        row.last = event.at;
        row.dayOnly = event.day_only === true;
        row.decision = event.decision;
      }
      hosts.set(row.host, row);
    }
    for (const owner of state.exposure?.owners || []) {
      for (const domain of owner.domains || []) {
        if (!domain.host) continue;
        const row = hosts.get(domain.host) || {host: domain.host, recent: 0, passed: 0, blocked: 0};
        row.reference = owner.owner || 'Tracker reference';
        row.recorded = {passed: domain.allowed, blocked: domain.blocked};
        hosts.set(row.host, row);
      }
    }
    return [...hosts.values()].filter((row) => {
      if (state.search && !row.host.includes(state.search)) return false;
      if (state.filter === 'passed') return row.passed > 0 || row.recorded?.passed > 0;
      if (state.filter === 'blocked') return row.blocked > 0 || row.recorded?.blocked > 0;
      if (state.filter === 'review') return row.reference && row.recorded?.passed > 0;
      return true;
    }).sort((a, b) => Number(b.last || 0) - Number(a.last || 0) || a.host.localeCompare(b.host));
  }
  function renderList() {
    const rows = destinations();
    $('monitor-count').textContent = count(rows.length) + (rows.length === 1 ? ' destination' : ' destinations');
    $('monitor-list').replaceChildren(...rows.map((row) => {
      const button = node('button', null, 'destination');
      button.type = 'button';
      button.dataset.host = row.host;
      button.setAttribute('aria-pressed', String(row.host === state.host));
      const passed = row.passed > 0 || row.recorded?.passed > 0;
      const blocked = row.blocked > 0 || row.recorded?.blocked > 0;
      const symbol = node('span', blocked && !passed ? '⊘' : passed ? '↗' : '·', 'destination-symbol');
      symbol.setAttribute('aria-hidden', 'true');
      const identity = node('span', null, 'destination-identity');
      identity.append(node('strong', row.host), node('span', (passed && blocked ? 'Passed and blocked' : blocked ? 'Blocked' : passed ? 'Passed' : 'Observed') + (row.reference ? ' · ' + row.reference : ''), 'muted caption'));
      const record = node('span', null, 'destination-record');
      record.append(node('span', row.recent ? count(row.recent) + ' recent' : count((row.recorded?.passed || 0) + (row.recorded?.blocked || 0))), node('span', row.recent ? time(row.last, row.dayOnly ? calendar : clock) : 'In selected period', 'muted caption'));
      button.append(symbol, identity, record);
      button.addEventListener('click', () => void select(row.host));
      return button;
    }));
    $('monitor-empty').hidden = rows.length > 0;
    $('monitor-empty').textContent = state.search ? 'No destinations match. Enter a full hostname to inspect its saved policy.' : 'No destinations in this sample. Browse normally, then refresh.';
    $('monitor-scope').textContent = 'Recent proxy sample: ' + count(state.events.length) + ' records. Tracker matches also include the selected recording period.';
  }
  function section(title) {
    const block = node('section', null, 'inspector-section');
    block.append(node('h3', title));
    return block;
  }
  function fact(block, label, value) {
    const row = node('div', null, 'inspector-fact');
    row.append(node('dt', label), node('dd', value));
    block.append(row);
  }
  function renderDetail() {
    const content = $('monitor-detail');
    if (!state.host) {
      content.replaceChildren(node('div', '↗', 'inspector-placeholder-icon'), node('h2', 'Inspect a destination'), node('p', 'Select a hostname to see its saved rule, recorded decisions, and tracker reference.', 'muted'));
      return;
    }
    const title = node('div', null, 'inspector-title');
    const back = node('button', '← Destinations', 'btn monitor-back');
    back.type = 'button';
    back.addEventListener('click', () => {
      $('monitor-workspace').classList.remove('show-inspector');
      $('monitor-list').querySelector('button[aria-pressed="true"]')?.focus();
    });
    title.append(back, node('p', 'DESTINATION', 'eyebrow'), node('h2', state.host));
    content.replaceChildren(title);
    if (!state.detail) {
      content.append(node('p', 'Reading saved policy and recorded evidence…', 'muted inspector-section'));
      return;
    }
    if (state.detail.error) {
      content.append(node('p', state.detail.error, 'notice'));
      return;
    }
    const {policy = {}, observation = {}, attribution = {}} = state.detail;
    const policyBlock = section('Saved policy');
    const labels = {allowed: 'Would allow', blocked: 'Would block', observed: 'Observed only'};
    policyBlock.append(node('p', labels[policy.decision] || 'Not checked', 'policy-decision'), node('p', policy.reason || 'No current policy result is available.', 'muted'));
    const actions = node('div', null, 'inspector-actions');
    for (const [flag, action, label] of [['can_block', 'block', 'Block domain…'], ['can_unblock', 'unblock', 'Remove block…'], ['can_allow', 'allow', 'Allow temporarily…'], ['can_remove_allow', 'remove_allow', 'Remove temporary allow…']]) {
      if (policy[flag] !== true) continue;
      const button = node('button', label, 'btn');
      button.type = 'button';
      button.addEventListener('click', () => bridge.action(action, state.host));
      actions.append(button);
    }
    policyBlock.append(actions, node('p', 'System-proxy hostname policy' + (policy.checked_at ? ' · checked ' + time(policy.checked_at, clock) : ''), 'muted caption'));
    if (policy.expires_at) policyBlock.append(node('p', 'Temporary allow ends ' + time(policy.expires_at), 'muted caption'));
    content.append(policyBlock);
    const evidence = section('Recorded evidence');
    evidence.append(node('p', observation.window_hours ? 'Last ' + observation.window_hours + ' hours · ' + (observation.partial ? 'partial recording' : 'completed recording windows') : 'Recording window unavailable', 'muted caption'));
    const metrics = node('div', null, 'inspector-counts');
    for (const [key, label] of [['passed', 'Passed'], ['blocked', 'Blocked']]) {
      const metric = node('div');
      metric.append(node('strong', count(observation[key])), node('span', label, 'muted caption'));
      metrics.append(metric);
    }
    evidence.append(metrics);
    if (Number.isSafeInteger(observation.passed) && Number.isSafeInteger(observation.blocked) && observation.passed + observation.blocked > 0) {
      const meter = node('div', null, 'decision-meter');
      meter.setAttribute('role', 'img');
      meter.setAttribute('aria-label', count(observation.passed) + ' passed and ' + count(observation.blocked) + ' blocked decisions');
      const bar = node('span');
      bar.style.width = (100 * observation.blocked / (observation.passed + observation.blocked)) + '%';
      meter.append(bar);
      evidence.append(meter);
    }
    const facts = node('dl');
    if (observation.last_seen) fact(facts, String(observation.timestamp_precision).includes('window') ? 'Last recording window' : 'Last recorded', time(observation.last_seen));
    if (observation.processes?.length) fact(facts, 'Recorded apps', observation.processes.map((item) => item.name).join(', '));
    evidence.append(facts);
    if (!observation.available) evidence.append(node('p', observation.detail || 'No retained measurements are available for this host.', 'muted caption'));
    content.append(evidence);
    const reference = section('Rule & reference');
    const sources = node('dl');
    fact(sources, 'Rule source', String(policy.source || 'Not available').replaceAll('_', ' '));
    if (attribution.owner) fact(sources, 'Reference owner', attribution.owner);
    if (attribution.classification) fact(sources, 'Classification', attribution.classification.replaceAll('_', ' '));
    if (attribution.matched_domain) fact(sources, 'Reference match', attribution.matched_domain);
    reference.append(sources);
    const scope = node('details', null, 'inspector-limitations');
    scope.append(node('summary', 'About this evidence'), node('p', 'These are hostname filtering decisions. Encrypted content is not inspected. Tracker references classify destinations; a match alone does not show what information was sent. Counts can omit unrecorded traffic.', 'muted caption'));
    if (observation.detail) scope.append(node('p', observation.detail, 'muted caption'));
    reference.append(scope);
    content.append(reference);
  }
  async function select(host, reveal = true) {
    state.host = host;
    state.detail = null;
    const request = ++state.request;
    if (reveal) $('monitor-workspace').classList.add('show-inspector');
    renderList();
    renderDetail();
    try {
      const result = await bridge.api('/api/connection?' + new URLSearchParams({host}));
      if (request === state.request) state.detail = result;
    } catch (error) {
      if (request === state.request) state.detail = {error: error.message};
    }
    if (request === state.request) renderDetail();
  }
  return {
    attach(value) {
      bridge = value;
      $('monitor-search').addEventListener('input', (event) => {
        event.target.setCustomValidity('');
        state.search = event.target.value.trim().toLowerCase();
        renderList();
      });
      $('monitor-search-form').addEventListener('submit', (event) => {
        event.preventDefault();
        const host = state.search;
        if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(host)) void select(host);
        else {
          $('monitor-search').setCustomValidity('Enter a full hostname, such as example.com.');
          $('monitor-search').reportValidity();
        }
      });
      $('monitor-filters').addEventListener('click', (event) => {
        const button = event.target.closest('button[data-filter]');
        if (!button) return;
        state.filter = button.dataset.filter;
        for (const item of $('monitor-filters').querySelectorAll('button')) item.setAttribute('aria-pressed', String(item === button));
        renderList();
      });
      renderList();
      renderDetail();
    },
    update(value) {
      if (Object.hasOwn(value, 'events')) state.events = value.events || [];
      if (Object.hasOwn(value, 'exposure')) state.exposure = value.exposure;
      renderList();
      if (!state.host && state.events.length && window.matchMedia('(min-width: 701px)').matches) {
        const first = destinations()[0];
        if (first) void select(first.host, false);
      }
    },
    refreshSelection() { return state.host && state.detail ? select(state.host, false) : Promise.resolve(); },
  };
})();
