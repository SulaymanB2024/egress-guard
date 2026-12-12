'use strict';

// Authentication, rule changes and the recording-period request belong to app.js.
window.EGMonitor = (() => {
  const $ = (id) => document.getElementById(id);
  const number = new Intl.NumberFormat();
  const clock = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit'});
  const stamp = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
  const calendar = new Intl.DateTimeFormat(undefined, {month: 'short', day: 'numeric'});
  const wide = window.matchMedia('(min-width: 701px)');
  const state = {events: undefined, exposure: undefined, filter: 'all', search: '', host: null, detail: null, request: 0};
  let bridge;
  let listSignature;
  const node = (tag, text, cls) => {
    const value = document.createElement(tag);
    if (text != null) value.textContent = text;
    if (cls) value.className = cls;
    return value;
  };
  const known = (value) => Number.isSafeInteger(value) && value >= 0;
  const count = (value) => known(value) ? number.format(value) : '—';
  const hostsLabel = (value) => count(value) + (value === 1 ? ' destination' : ' destinations');
  const period = () => $('exposure-hours').selectedOptions[0].textContent;
  const time = (value, formatter = stamp) => {
    if (!value) return 'Not recorded';
    const date = new Date(typeof value === 'number' && value < 1e12 ? value * 1000 : value);
    return Number.isFinite(date.getTime()) ? formatter.format(date) : 'Not recorded';
  };

  // A short activity sample and the tracker rollup can overlap. Never add them.
  function trackerReport() {
    const data = state.exposure;
    if (data === undefined) return {message: 'Reading tracker matches…'};
    if (data?.state === 'collecting') return {message: 'Waiting for the first completed recording interval.'};
    if (data?.state !== 'available' || data.available === false || !Array.isArray(data.owners) ||
        data.window?.requested_hours !== Number($('exposure-hours').value)) {
      return {message: 'Tracker records unavailable. Refresh to try again.'};
    }
    const sources = Array.isArray(data.sources) ? data.sources : [];
    if (!sources.some((source) => ['fresh', 'stale'].includes(source?.state))) {
      return {message: 'Tracker list unavailable. Check block lists in Protection.'};
    }
    const matches = new Map();
    const coverage = data.coverage || {};
    let truncated = coverage.truncated || coverage.owners_shown < coverage.owners_total;
    for (const owner of data.owners) {
      if (!Array.isArray(owner.domains)) { truncated = true; continue; }
      if (owner.domains_count > owner.domains.length) truncated = true;
      for (const domain of owner.domains) {
        if (typeof domain?.host !== 'string' || !domain.host || matches.has(domain.host)) { truncated = true; continue; }
        if (!known(domain.allowed) || !known(domain.blocked)) truncated = true;
        matches.set(domain.host, {owner: typeof owner.owner === 'string' && owner.owner || 'Tracker reference',
          passed: known(domain.allowed) ? domain.allowed : null,
          blocked: known(domain.blocked) ? domain.blocked : null});
      }
    }
    const passed = [...matches.values()].reduce((sum, item) => sum + (item.passed ?? 0), 0);
    const total = data.totals?.allowed;
    const notes = [];
    if (truncated || !known(total) || passed !== total) {
      notes.push(known(total) && passed < total
        ? 'The destination list covers ' + count(passed) + ' of ' + count(total) + ' passed matches.'
        : 'Only part of the destination list is available.');
    }
    if (sources.some((source) => source?.state === 'stale')) notes.push('Tracker list is out of date.');
    const {from, to} = data.window;
    const partial = !from || !to || data.checked_at - to > 120 || to - from < data.window.requested_hours * 3600 - 120 ||
      coverage.gaps || coverage.overflow_events || coverage.hidden_domains;
    if (partial) notes.push('Recording is partial.');
    return {matches, notes, from, to};
  }

  function destinations(report) {
    const hosts = new Map();
    const get = (host) => {
      if (!hosts.has(host)) hosts.set(host, {host, recent: 0, passed: 0, blocked: 0});
      return hosts.get(host);
    };
    for (const event of state.events || []) {
      if (typeof event?.host !== 'string' || !event.host) continue;
      const row = get(event.host);
      row.recent++;
      if (event.decision === 'allowed') row.passed++;
      if (event.decision === 'blocked') row.blocked++;
      if (!row.last || event.at > row.last) {
        row.last = event.at;
        row.dayOnly = event.day_only === true;
      }
    }
    report.matches?.forEach((match, host) => { get(host).match = match; });
    const found = [...hosts.values()].filter((row) => !state.search || row.host.includes(state.search) ||
      row.match?.owner.toLowerCase().includes(state.search));
    const review = found.filter((row) => row.match?.passed > 0);
    const rows = state.filter === 'review' ? review : found.filter((row) =>
      state.filter === 'all' || row[state.filter] > 0 || row.match?.[state.filter] > 0);
    rows.sort((a, b) => {
      if (state.filter === 'review') return b.match.passed - a.match.passed || a.host.localeCompare(b.host);
      return Number(b.last || 0) - Number(a.last || 0) || a.host.localeCompare(b.host);
    });
    return {rows, review};
  }

  function destinationButton(row, reviewing, maximum) {
    const button = node('button', null, 'destination');
    button.type = 'button';
    button.dataset.host = row.host;
    button.setAttribute('aria-pressed', String(row.host === state.host));
    const passed = (!reviewing && row.passed > 0) || row.match?.passed > 0;
    const blocked = (!reviewing && row.blocked > 0) || row.match?.blocked > 0;
    button.dataset.outcome = passed && blocked ? 'mixed' : blocked ? 'blocked' : passed ? 'passed' : 'observed';
    const identity = node('span', null, 'destination-identity');
    const host = node('strong', row.host);
    host.title = row.host;
    identity.append(host);
    const record = node('span', null, 'destination-record');
    button.append(identity);
    if (reviewing) {
      identity.append(node('span', row.match.owner, 'muted caption review-name'));
      const track = node('span', null, 'review-track');
      const fill = node('span');
      fill.style.width = (row.match.passed / maximum * 100) + '%';
      track.setAttribute('aria-hidden', 'true');
      track.append(fill);
      button.append(track);
      record.append(node('span', count(row.match.passed) + ' passed', 'review-passed'),
        node('span', count(row.match.blocked) + ' blocked', 'muted caption'));
    } else {
      const label = passed && blocked ? 'Passed and blocked' : blocked ? 'Blocked' : passed ? 'Passed' : 'Observed';
      identity.append(node('span', label + (row.match ? ' · ' + row.match.owner : ''), 'muted caption destination-status'));
      if (row.recent) {
        record.append(node('span', count(row.recent) + ' recent'),
          node('span', time(row.last, row.dayOnly ? calendar : clock), 'muted caption'));
        if (row.match) identity.append(node('span', period() + ' · ' + count(row.match.passed) +
          ' passed · ' + count(row.match.blocked) + ' blocked', 'muted caption recorded-match'));
      } else {
        const {passed, blocked} = row.match;
        record.append(node('span', known(passed) && known(blocked) ? count(passed + blocked) : '—'),
          node('span', period(), 'muted caption'));
      }
    }
    button.append(record);
    button.addEventListener('click', () => void select(row.host));
    return button;
  }

  function renderList() {
    const report = trackerReport();
    const {rows, review} = destinations(report);
    const reviewing = state.filter === 'review';
    const list = $('monitor-list');
    const active = list.contains(document.activeElement) ? document.activeElement.dataset.host : null;
    const countText = report.matches ? count(review.length) : '—';
    $('monitor-review-count').parentElement.setAttribute('aria-label', report.matches
      ? 'Review ' + hostsLabel(review.length) + ' with passed tracker matches'
      : 'Review tracker matches');
    $('monitor-review-count').textContent = countText;
    $('monitor-review').hidden = !reviewing;
    $('monitor-hours').value = $('exposure-hours').value;
    $('monitor-count').textContent = reviewing && !report.matches ? 'Destinations' : hostsLabel(rows.length);
    $('monitor-unit').textContent = reviewing ? 'Proxy decisions' : 'Recorded';
    $('monitor-review-summary').textContent = report.matches && report.from && report.to
      ? time(report.from) + ' – ' + time(report.to) : 'System proxy · ' + period();
    $('monitor-review-note').textContent = (report.notes || []).join(' ');
    $('monitor-review-note').hidden = !report.notes?.length;
    const eventScope = state.events === undefined ? 'Reading recent activity…' : state.events === null
      ? 'Recent activity unavailable.' : count(state.events.length) + ' recent proxy records.';
    $('monitor-scope').textContent = reviewing
      ? 'A match identifies a hostname on a tracker list. The proxy cannot tell what information was sent.'
      : eventScope + ' ' + (report.message || 'Tracker matches use the last ' + period() + '.');
    const empty = $('monitor-empty');
    empty.hidden = rows.length > 0;
    empty.textContent = (reviewing && report.message) || (state.search
      ? 'No matching destinations. Enter a full hostname to inspect its saved policy.'
      : reviewing ? 'No passed tracker matches in the available destination list.'
      : state.events == null ? eventScope : 'No matching destinations in this sample.');
    // Polls change timestamps even when every row is identical. Leave focused
    // buttons and the reading position alone unless their content changed.
    const signature = JSON.stringify([state.filter, period(), rows]);
    if (listSignature === signature) return rows;
    listSignature = signature;
    const maximum = reviewing ? rows[0]?.match.passed : 0;
    list.replaceChildren(...rows.map((row) => destinationButton(row, reviewing, maximum)));
    if (active) {
      const target = [...list.children].find((button) => button.dataset.host === active);
      (target || $('monitor-search')).focus({preventScroll: true});
    }
    return rows;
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
    back.addEventListener('click', leaveInspector);
    const heading = node('h2', state.host);
    heading.tabIndex = -1;
    title.append(back, heading);
    content.replaceChildren(title);
    if (state.filter === 'review') {
      const match = trackerReport().matches?.get(state.host);
      const note = node('p', null, 'inspector-review');
      if (match?.passed > 0) {
        note.append(node('strong', match.owner), node('span', period() + ' · ' + count(match.passed) +
          ' passed · ' + count(match.blocked) + ' blocked', 'muted'));
      } else {
        note.textContent = 'Outside the current tracker review.';
      }
      title.append(note);
    }
    if (!state.detail) {
      content.append(node('p', 'Reading saved policy and recorded evidence…', 'muted inspector-section'));
      return;
    }
    if (state.detail.error) {
      const retry = node('button', 'Try again', 'btn inspector-retry');
      retry.type = 'button';
      retry.addEventListener('click', () => void select(state.host, false));
      content.append(node('p', state.detail.error, 'notice'), retry);
      return;
    }
    const {policy = {}, observation = {}, attribution = {}} = state.detail;
    const policyBlock = section('Saved policy');
    const labels = {allowed: 'Would allow', blocked: 'Would block', observed: 'Observed only'};
    policyBlock.append(node('p', labels[policy.decision] || 'Not checked', 'policy-decision'), node('p', policy.reason || 'No current policy result is available.', 'muted'));
    const actions = node('div', null, 'inspector-actions');
    for (const [flag, action, label] of [['can_block', 'block', 'Block domain…'], ['can_unblock', 'unblock', 'Remove block…'], ['can_allow', 'allow', 'Allow temporarily…'], ['can_remove_allow', 'remove_allow', 'Remove temporary allow…']]) {
      if (policy[flag] !== true || !bridge.canChangeRule(action)) continue;
      const button = node('button', label, 'btn');
      button.type = 'button';
      const host = state.host;
      button.dataset.action = action;
      button.addEventListener('click', () => {
        if (state.host === host && content.getAttribute('aria-busy') !== 'true' && bridge.canChangeRule(action)) bridge.action(action, host);
      });
      actions.append(button);
    }
    policyBlock.append(actions, node('p', 'System-proxy hostname policy' + (policy.checked_at ? ' · checked ' + time(policy.checked_at, clock) : ''), 'muted caption'));
    if (policy.expires_at) policyBlock.append(node('p', 'Temporary allow ends ' + time(policy.expires_at), 'muted caption'));
    content.append(policyBlock);
    const evidence = section('Recorded evidence');
    const measured = observation.available === true && observation.state !== 'observed' &&
      known(observation.passed) && known(observation.blocked);
    const scopeLabel = measured && observation.window_hours
      ? 'Last ' + observation.window_hours + ' hours · ' + (observation.partial ? 'partial recording' : 'completed recording windows')
      : observation.detail || 'No retained measurements are available for this host.';
    evidence.append(node('p', scopeLabel, 'muted caption'));
    const metrics = node('div', null, 'inspector-counts');
    for (const [key, label] of [['passed', 'Passed'], ['blocked', 'Blocked']]) {
      const metric = node('div');
      metric.append(node('strong', measured ? count(observation[key]) : '—'), node('span', label, 'muted caption'));
      metrics.append(metric);
    }
    evidence.append(metrics);
    if (measured && observation.passed + observation.blocked > 0) {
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
    if (observation.detail && measured) scope.append(node('p', observation.detail, 'muted caption'));
    reference.append(scope);
    content.append(reference);
  }

  function leaveInspector() {
    $('monitor-workspace').classList.remove('show-inspector');
    ($('monitor-list').querySelector('button[aria-pressed="true"]') || $('monitor-search')).focus();
  }

  function updateDetail() {
    const content = $('monitor-detail');
    const active = content.contains(document.activeElement) ? document.activeElement : null;
    const expanded = content.querySelector('details')?.open;
    renderDetail();
    if (expanded && content.querySelector('details')) content.querySelector('details').open = true;
    if (content.getAttribute('aria-busy') === 'true') {
      for (const button of content.querySelectorAll('[data-action]')) button.setAttribute('aria-disabled', 'true');
    }
    if (!active) return;
    const sameAction = active.dataset.action && [...content.querySelectorAll('[data-action]')]
      .find((button) => button.dataset.action === active.dataset.action);
    const sameControl = active.matches('summary') ? content.querySelector('summary')
      : active.matches('.monitor-back') ? content.querySelector('.monitor-back') : sameAction;
    (sameControl || content.querySelector('h2'))?.focus({preventScroll: true});
  }

  function clearSelection() {
    state.request++;
    listSignature = null;
    state.host = null;
    state.detail = null;
    $('monitor-detail').removeAttribute('aria-busy');
    $('monitor-workspace').classList.remove('show-inspector');
    renderDetail();
  }

  async function select(host, reveal = true) {
    const refreshing = !reveal && state.host === host && state.detail;
    const request = ++state.request;
    state.host = host;
    const content = $('monitor-detail');
    if (reveal) $('monitor-workspace').classList.add('show-inspector');
    if (!refreshing) {
      state.detail = null;
      for (const button of $('monitor-list').children) {
        button.setAttribute('aria-pressed', String(button.dataset.host === host));
      }
      renderDetail();
      if (reveal && !wide.matches) {
        const back = content.querySelector('.monitor-back');
        back.focus({preventScroll: true});
        back.scrollIntoView({block: 'nearest'});
      }
    }
    content.setAttribute('aria-busy', 'true');
    for (const button of content.querySelectorAll('[data-action]')) button.setAttribute('aria-disabled', 'true');
    try {
      const result = await bridge.api('/api/connection?' + new URLSearchParams({host}));
      if (request !== state.request) return;
      state.detail = result?.host === host ? result : {error: 'The service returned a different destination. Try again.'};
    } catch (error) {
      if (request !== state.request) return;
      state.detail = {error: error.message || 'Could not read this destination.'};
    }
    content.removeAttribute('aria-busy');
    updateDetail();
  }

  function showFilter(button) {
    state.filter = button.dataset.filter;
    for (const item of $('monitor-filters').querySelectorAll('button')) {
      item.setAttribute('aria-pressed', String(item === button));
    }
    const rows = renderList();
    $('monitor-list').scrollTop = 0;
    if (!wide.matches) return;
    // Switching to review is an explicit request for the leading passed host.
    if (!rows.length) clearSelection();
    else if (state.filter === 'review' || !rows.some((row) => row.host === state.host)) void select(rows[0].host, false);
    else updateDetail();
  }

  return {
    attach(value) {
      bridge = value;
      const reviewHours = $('monitor-hours');
      const hours = $('exposure-hours');
      reviewHours.replaceChildren(...[...hours.options].map((option) => option.cloneNode(true)));
      reviewHours.addEventListener('change', () => {
        hours.value = reviewHours.value;
        hours.dispatchEvent(new Event('change'));
      });
      $('monitor-search').addEventListener('input', (event) => {
        event.target.setCustomValidity('');
        state.search = event.target.value.trim().toLowerCase();
        renderList();
        $('monitor-list').scrollTop = 0;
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
        if (button) showFilter(button);
      });
      $('monitor-detail').addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !wide.matches) leaveInspector();
      });
      renderList();
      renderDetail();
    },
    update(value) {
      if (Object.hasOwn(value, 'events')) state.events = Array.isArray(value.events) ? value.events : null;
      if (Object.hasOwn(value, 'exposure')) {
        state.exposure = value.exposure;
        if (state.filter === 'review' && value.exposure === undefined) clearSelection();
      }
      const rows = renderList();
      if (state.filter === 'review' && Object.hasOwn(value, 'exposure') && state.detail) updateDetail();
      if (!state.host && rows.length && wide.matches && (state.events !== undefined || state.filter === 'review')) {
        void select(rows[0].host, false);
      }
    },
    clear() {
      state.events = undefined;
      state.exposure = undefined;
      state.search = '';
      $('monitor-search').value = '';
      clearSelection();
      renderList();
    },
    refreshSelection() { return state.host && state.detail ? select(state.host, false) : Promise.resolve(); },
  };
})();
