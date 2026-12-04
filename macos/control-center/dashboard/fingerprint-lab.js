'use strict';

window.EGFingerprint = (() => {
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? new Intl.NumberFormat().format(value) : '—';
  const node = (tag, text, cls) => {
    const item = document.createElement(tag);
    if (text != null) item.textContent = text;
    if (cls) item.className = cls;
    return item;
  };
  const word = (value) => ({STABLE: 'Stable', VARIABLE: 'Variable', INCOMPLETE: 'Incomplete', NOT_TESTED: 'Not tested',
    MEASURED: 'Measured', UNSUPPORTED: 'Unsupported', NOT_APPLICABLE: 'Not applicable', TIMEOUT: 'Timed out',
    CONTROL_FAILED: 'Control failed', ERROR: 'Error', AGREES_WHERE_MEASURED: 'Agrees where measured',
    INCONSISTENT: 'Inconsistent'}[value] || String(value || 'Not tested').replaceAll('_', ' ').toLowerCase());
  return {render(report) {
    const content = document.getElementById('lab-content');
    const lab = report?.fingerprint_lab;
    if (!lab?.probe_count || !Array.isArray(lab.probes)) {
      content.replaceChildren(node('p', 'No versioned probe run has been recorded yet.', 'subhead'),
        node('p', 'Run the local fingerprint profile to measure rendering, hardware hints, cross-realm consistency, and linkability. Existing privacy checks are available below.', 'muted'));
      return;
    }
    const configuration = lab.configuration || {};
    const meta = node('div', null, 'lab-meta');
    const generated = lab.generated_at || report.generated_at;
    const at = new Date(typeof generated === 'number' ? generated * 1000 : generated);
    meta.append(node('span', Number.isFinite(at.getTime()) ? 'Run ' + at.toLocaleString() : 'Run date unavailable'),
      node('span', lab.stale ? 'Stale result' : 'Local, disposable profiles'),
      node('span', count(configuration.profiles_per_arm) + ' profiles per arm · ' + count(configuration.sites) + ' sites · ' + count(configuration.rounds) + ' loads'));
    const summary = node('div', null, 'lab-summary');
    for (const [value, label] of [[lab.probe_count, 'Versioned probes'], [Object.keys(lab.context_counts || {}).length, 'Browser contexts'],
      [lab.summary?.stable_cross_site, 'Stable across sites'], [lab.summary?.stable_across_profiles, 'Stable across fresh profiles']]) {
      const metric = node('div');
      metric.append(node('strong', count(value)), node('span', label));
      summary.append(metric);
    }
    const explanation = node('p', 'A stable signal may help a tracker link visits. This measures repeatability on this Mac; it does not estimate uniqueness among people.', 'muted caption');
    const table = node('table', null, 'lab-table');
    const head = node('thead');
    const header = node('tr');
    for (const title of ['Probe', 'Contexts', 'Across sites', 'Fresh profiles', 'Result']) {
      const cell = node('th', title);
      cell.scope = 'col';
      header.append(cell);
    }
    head.append(header);
    const body = node('tbody');
    for (const probe of lab.probes) {
      const row = node('tr');
      const name = node('td', probe.id.replaceAll('-', ' '));
      name.append(node('p', probe.family + ' · v' + probe.version, 'muted caption'));
      name.title = probe.detail || '';
      const realms = node('td', count(probe.contexts_measured?.length));
      realms.title = (probe.contexts_measured || []).join(', ');
      const state = node('td', word(probe.status));
      if (probe.lattice_complete === false) state.append(node('p', 'Coverage incomplete', 'muted caption'));
      row.append(name, realms, node('td', word(probe.persistence)), node('td', word(probe.cross_profile)), state);
      body.append(row);
    }
    table.append(head, body);
    const wrap = node('div', null, 'table-wrap');
    wrap.append(table);
    const timing = lab.timing || {};
    const cost = node('p', (Number.isFinite(timing.total_ms) ? (timing.total_ms / 1000).toFixed(1) + ' seconds elapsed · ' : '') +
      count(lab.observation_count) + ' observations. The lab runs separately from browsing.', 'muted caption');
    const notes = node('p', count(lab.summary?.incomplete) + ' incomplete · ' + count(lab.summary?.inconsistent) + ' inconsistent · ' + count(lab.status_counts?.UNSUPPORTED || 0) + ' unsupported observations', 'muted caption');
    content.replaceChildren(meta, summary, explanation, notes, wrap, cost);
  }};
})();
