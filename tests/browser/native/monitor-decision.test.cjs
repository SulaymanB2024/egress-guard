// node --test tests/browser/native/monitor-decision.test.cjs with playwright on NODE_PATH.
// CHROMIUM_PATH may point to a locally installed headless Chromium.
'use strict';
const path = require('node:path');
const {test, before, after} = require('node:test');
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
// All HTTP requests are intercepted. No real session, browser profile or proxy.
const browserLaunch = () =>
  chromium.launch({headless: true, executablePath: process.env.CHROMIUM_PATH || undefined});
const now = Date.parse('2026-12-11T16:42:00Z') / 1000;

function report(hours = 24) {
  const owners = [
    {owner: 'Cloud Metrics', domains: [{host: 'metrics.example', allowed: 9, blocked: 45}]},
    {
      owner: 'Northstar Ads',
      domains: [
        {host: 'ads.example', allowed: 128, blocked: 0},
        {host: 'stats.example', allowed: 4, blocked: 2},
      ],
    },
    {owner: 'Beacon Analytics', domains: [{host: 'events.example', allowed: 32, blocked: 3}]},
    {owner: 'West Marketing', domains: [{host: 'pixel.example', allowed: 0, blocked: 17}]},
  ];
  return {
    available: true,
    state: 'available',
    checked_at: now,
    sources: [{state: 'fresh'}],
    window: {from: now - hours * 3600, to: now, requested_hours: hours},
    coverage: {owners_shown: 4, owners_total: 4},
    owners,
    totals: {allowed: 173, blocked: 67, matched: 240, events: 1200, other: 960},
  };
}

async function fixture(browser, folder, width = 1440, colorScheme = 'light') {
  const page = await browser.newPage({
    viewport: {width, height: width < 701 ? 844 : 900},
    locale: 'en-US',
    timezoneId: 'America/Chicago',
    colorScheme,
    serviceWorkers: 'block',
  });
  page.setDefaultTimeout(3000);
  const errors = [],
    calls = [],
    requests = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const events = 'sync metrics assets api images stats mail status cache fonts accounts calendar news lookup'
    .split(' ')
    .flatMap((name, i) =>
      Array.from({length: 1 + ((i * 11 + 7) % 5)}, () => ({
        host: name + '.example',
        decision: i === 2 ? 'observed' : i % 5 && i !== 1 ? 'allowed' : 'blocked',
        at: now - i * 70,
      })),
    );
  const data = {
    status: {
      checked_at: now,
      protection: {state: 'active'},
      controls: {pause_minutes: [5], allow_minutes: [10], block: true},
      csrf_token: 'synthetic',
    },
    activity: {available: true, events},
    report: report(),
    connection: (host) => {
      const owner = data.report?.owners?.find((o) => o.domains.some((d) => d.host === host));
      const domain = owner?.domains.find((d) => d.host === host);
      const allowed = host !== 'metrics.example';
      return {
        host,
        policy: {
          decision: allowed ? 'allowed' : 'blocked',
          source: allowed ? 'default' : 'tracker_list',
          can_block: allowed,
          can_allow: !allowed,
          reason: allowed ? 'No saved rule blocks this destination.' : 'Matched a domain on the tracker list.',
          checked_at: now,
        },
        observation: {
          available: true,
          state: 'available',
          last_seen: now,
          window_hours: 24,
          partial: true,
          passed: domain?.allowed ?? 12,
          blocked: domain?.blocked ?? 0,
          processes: [{name: 'System proxy · app unknown'}],
          timestamp_precision: 'recorded window',
        },
        attribution: owner ? {owner: owner.owner, matched_domain: host, classification: 'listed_tracker'} : {},
      };
    },
  };
  await page.addInitScript(() => sessionStorage.setItem('mac-protection-session', 'x'.repeat(43)));
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== 'http://monitor.test' || request.method() !== 'GET') {
      errors.push('unexpected request ' + url.pathname);
      return route.abort();
    }
    if (!url.pathname.startsWith('/api/')) {
      const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (!['index.html', 'app.js', 'monitor.js', 'workspace.css', 'app.css', 'fingerprint-lab.js', 'marks.js', 'companies.js', 'bugs.js'].includes(file))
        return route.abort();
      return route.fulfill({
        path: path.join(folder, file),
        headers: {
          'Content-Security-Policy':
            "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        },
      });
    }
    requests.push(url.pathname);
    let payload;
    switch (url.pathname) {
      case '/api/status':
        payload = data.status;
        break;
      case '/api/overview':
        payload = {layers: [{id: 'proxy', name: 'Proxy', state: 'protected', word: 'On'}]};
        break;
      case '/api/learning':
        payload = {};
        break;
      case '/api/activity':
        payload = data.activity;
        break;
      case '/api/intelligence':
        payload =
          typeof data.report === 'function' ? await data.report(+url.searchParams.get('hours')) : data.report;
        break;
      case '/api/connection': {
        const host = url.searchParams.get('host');
        calls.push(host);
        payload = await data.connection(host);
        break;
      }
      default:
        errors.push('unexpected API ' + url.pathname);
        return route.abort();
    }
    if (payload === 401) return route.fulfill({status: 401, json: {message: 'Session expired.'}});
    if (payload === null) return route.fulfill({status: 503, json: {message: 'Fixture unavailable.'}});
    return route.fulfill({status: 200, json: payload});
  });
  await page.goto('http://monitor.test/');
  await page.locator('.destination[data-host="ads.example"]').waitFor();
  await page.waitForFunction(() => document.querySelector('#status-word')?.textContent === 'Protected');
  if (width >= 701) await page.locator('.policy-decision').waitFor();
  const clickFilter = (filter) => page.locator('[data-filter="' + filter + '"]').click();
  const list = () => page.locator('.destination').evaluateAll((items) => items.map((item) => item.dataset.host));
  const refresh = async () => {
    await page.evaluate(() => refresh(true));
  };
  const pick = (host) => page.locator('.destination[data-host="' + host + '"]').click();
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  return {page, data, calls, errors, requests, clickFilter, list, refresh, pick, overflow};
}

let browser;
before(async () => {
  browser = await browserLaunch();
});
after(async () => {
  await browser?.close();
});
async function setup(t, width = 1440) {
  const f = await fixture(browser, path.join(__dirname, '../../../macos/control-center/dashboard'), width);
  t.after(async () => {
    await f.page.close();
    assert.deepEqual(f.errors, []);
  });
  return f;
}

test('review ranks decisions separately from the overlapping activity sample and binds the inspector to the active host', async (t) => {
  const {page, list, clickFilter, pick, refresh, data, overflow} = await setup(t);
  const row = page.locator('.destination[data-host="metrics.example"]');
  assert.match(await row.innerText(), /4 recent/);
  assert.match(await row.innerText(), /9 passed · 45 blocked/);
  assert.equal(await page.locator('#monitor-review-count').innerText(), '4');
  for (const filter of ['passed', 'blocked']) {
    await clickFilter(filter);
    assert.ok((await list()).includes('metrics.example'));
  }
  await clickFilter('review');
  assert.deepEqual(await list(), ['ads.example', 'events.example', 'metrics.example', 'stats.example']);
  assert.doesNotMatch(await row.innerText(), /recent/);
  assert.match(await row.innerText(), /9 passed\s+45 blocked/);
  await page.locator('.policy-decision').waitFor();
  assert.equal(await page.locator('.inspector-title h2').innerText(), 'ads.example');
  await page.locator('[data-action=block]').click();
  assert.match(await page.locator('#confirm-detail').innerText(), /ads\.example/);
  await page.locator('#cancel').click();
  await page.fill('#monitor-search', 'Northstar');
  assert.deepEqual(await list(), ['ads.example', 'stats.example']);
  await page.fill('#monitor-search', '');
  await pick('metrics.example');
  await page.locator('[data-action=allow]').waitFor();
  await page.locator('summary').filter({hasText: 'How this is counted'}).click();
  await refresh();
  assert.equal(await page.locator('.inspector-limitations').evaluate((el) => el.open), true);
  assert.equal(await page.evaluate(() => document.activeElement.tagName), 'SUMMARY');
  await row.focus();
  data.report.owners[0].domains[0].blocked = 51;
  await refresh();
  assert.equal(await page.evaluate(() => document.activeElement.dataset.host), 'metrics.example');
  assert.match(await row.innerText(), /51 blocked/);
  assert.equal(await overflow(), 0);
});

test('phone detail is keyboard accessible and returning after eviction has a visible focus target', async (t) => {
  const {page, clickFilter, refresh, data, overflow} = await setup(t, 390);
  await clickFilter('review');
  await page.locator('.destination').first().focus();
  await page.keyboard.press('Enter');
  await page.locator('.policy-decision').waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.matches('.monitor-back')), true);
  await page.keyboard.press('Escape');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.host), 'ads.example');
  await page.keyboard.press('Enter');
  await page.locator('.policy-decision').waitFor();
  data.report.owners.splice(1, 1);
  await refresh();
  assert.equal(await page.locator('.inspector-title h2').innerText(), 'ads.example');
  assert.match(await page.locator('.inspector-review').innerText(), /Outside/);
  await page.locator('.monitor-back').click();
  assert.equal(await page.evaluate(() => document.activeElement.id), 'monitor-search');
  const host = 'a-b'.repeat(20) + '.example';
  await page.fill('#monitor-search', host);
  await page.press('#monitor-search', 'Enter');
  await page.locator('.policy-decision').waitFor();
  assert.equal(await page.locator('.inspector-title h2').innerText(), host);
  assert.equal(await overflow(), 0);
});

test('changing periods clears old matches, ignores late responses and keeps the 24-hour reader distinct', async (t) => {
  const {page, clickFilter, list, data} = await setup(t);
  await clickFilter('review');
  const pending = Promise.withResolvers();
  const requested = Promise.withResolvers();
  data.report = async (hours) => {
    if (hours === 1) {
      requested.resolve();
      return pending.promise;
    }
    const result = report(hours);
    result.owners[1].domains[0].allowed = 500;
    result.totals.allowed = 545;
    return result;
  };
  await page.selectOption('#monitor-hours', '1');
  await requested.promise;
  assert.deepEqual(await list(), []);
  assert.equal(await page.locator('.inspector-actions').count(), 0);
  assert.match(await page.locator('#monitor-empty').innerText(), /Reading tracker/);
  await page.selectOption('#monitor-hours', '168');
  await page.locator('.review-passed').filter({hasText: '500 passed'}).waitFor();
  await page.locator('.policy-decision').waitFor();
  const late = page.waitForResponse((res) => res.url().endsWith('intelligence?hours=1'));
  pending.resolve(report(1));
  await late;
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
  assert.equal(await page.inputValue('#exposure-hours'), '168');
  assert.match(await page.locator('.inspector-review').innerText(), /7 days · 500 passed/);
  assert.match(await page.locator('#monitor-detail').innerText(), /Last 24 hours/);
});

test('missing, bounded and stale reports do not imply complete coverage or zero activity', async (t) => {
  const {page, clickFilter, list, refresh, data} = await setup(t, 320);
  await clickFilter('review');
  for (const [payload, message] of [
    [null, /unavailable/],
    [{state: 'collecting'}, /first completed/],
    [{...report(), sources: []}, /Tracker list unavailable/],
    [report(1), /unavailable/],
  ]) {
    data.report = payload;
    await refresh();
    assert.deepEqual(await list(), []);
    assert.equal(await page.locator('#monitor-review-count').innerText(), '—');
    assert.match(await page.locator('#monitor-empty').innerText(), message);
  }
  data.report = report();
  data.report.sources = [{state: 'stale'}];
  data.report.coverage = {gaps: 1, overflow_events: 3, owners_total: 25, owners_shown: 4};
  data.report.owners[0].domains[0].blocked = null;
  data.report.totals.allowed = 250;
  await refresh();
  assert.match(await page.locator('#monitor-review-note').innerText(), /173 of 250.*out of date.*partial/);
  assert.match(await page.locator('[data-host="metrics.example"]').innerText(), /— blocked/);
  data.report.owners = [];
  data.report.totals.allowed = 0;
  await refresh();
  assert.match(await page.locator('#monitor-empty').innerText(), /available destination list/);
  data.activity = null;
  await clickFilter('all');
  await refresh();
  assert.match(await page.locator('#monitor-scope').innerText(), /activity unavailable/);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0);
});

test('an old inspector response cannot redirect a rule, and failed lookups can be retried', async (t) => {
  const {page, data, pick} = await setup(t);
  const pending = Promise.withResolvers(),
    requested = Promise.withResolvers();
  const read = data.connection;
  data.connection = (host) => {
    if (host !== 'metrics.example') return read(host);
    requested.resolve();
    return pending.promise;
  };
  await pick('metrics.example');
  await requested.promise;
  await pick('ads.example');
  await page.locator('[data-action=block]').waitFor();
  const late = page.waitForResponse((res) => res.url().endsWith('connection?host=metrics.example'));
  pending.resolve(read('metrics.example'));
  await late;
  await page.locator('[data-action=block]').click();
  assert.match(await page.locator('#confirm-detail').innerText(), /ads\.example/);
  await page.locator('#cancel').click();
  for (const payload of [null, read('metrics.example')]) {
    data.connection = () => payload;
    await pick('events.example');
    await page.locator('.inspector-retry').waitFor();
    assert.equal(await page.locator('[data-action=block]').count(), 0);
    data.connection = read;
    await page.locator('.inspector-retry').click();
    await page.locator('[data-action=block]').waitFor();
    assert.equal(await page.locator('.inspector-title h2').innerText(), 'events.example');
  }
});

test('controls respect the controller, unknown counts stay unknown and session expiry clears visible records', async (t) => {
  const {page, refresh, data} = await setup(t);
  data.status.controls.block = false;
  const read = data.connection;
  data.connection = (host) => ({
    ...read(host),
    observation: {available: false, passed: 0, blocked: 0, detail: 'Observation unavailable.'},
  });
  await refresh();
  assert.equal(await page.locator('.inspector-actions button').count(), 0);
  assert.equal(await page.locator('.decision-meter').count(), 0);
  assert.deepEqual(await page.locator('.inspector-counts strong').allTextContents(), ['—', '—']);
  await page.fill('#monitor-search', 'metrics');
  data.status = 401;
  await refresh();
  assert.equal(await page.locator('#dashboard').isHidden(), true);
  assert.equal(await page.locator('#monitor-search').inputValue(), '');
  for (const id of ['monitor-list', 'monitor-detail', 'exposure-content']) {
    assert.doesNotMatch(await page.locator('#' + id).textContent(), /\.example/);
  }
});

test('unchanged rows retain identity and keyboard focus at the 20 by 20 tracker detail cap', async (t) => {
  const {page, clickFilter, overflow} = await setup(t);
  await clickFilter('review');
  const result = report();
  result.owners = Array.from({length: 20}, (_, i) => ({
    owner: 'Group ' + i,
    domains_count: 23,
    domains: Array.from({length: 20}, (_, j) => ({
      host: 'stats-' + i + '-' + j + '.example',
      allowed: 400 - i * 20 - j,
      blocked: 20 + j,
    })),
  }));
  result.totals.allowed = 91000;
  result.coverage = {owners_shown: 20, owners_total: 25, truncated: true};
  const state = await page.evaluate((exposure) => {
    window.EGMonitor.update({exposure});
    const list = document.querySelector('#monitor-list');
    const selected = list.children[256];
    selected.focus();
    const offset = list.scrollTop;
    exposure.checked_at++;
    window.EGMonitor.update({exposure});
    return [list.children.length, selected === document.activeElement, offset > 0 && offset === list.scrollTop];
  }, result);
  assert.deepEqual(state, [400, true, true]);
  assert.match(await page.locator('#monitor-review-note').innerText(), /80,200 of 91,000/);
  assert.equal(await overflow(), 0);
});
