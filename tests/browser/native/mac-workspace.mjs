// Native DOM/layout checks using synthetic local data; no installed rule is changed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {launch, waitFor} from '../support/cdp.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const assets = path.join(root, 'macos/control-center/dashboard');
const source = fs.readFileSync(path.join(assets, 'index.html'), 'utf8');
const start = source.indexOf('<div class="monitor-workspace"');
const end = source.indexOf('<details class="workspace-archive disclosure">', start);
assert(start >= 0 && end > start, 'workspace markup not found in index.html');
const workspace = source.slice(start, end);
const detail = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/connection-detail.json')));
const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/app.css"><link rel="stylesheet" href="/workspace.css"><main>${workspace}<select id="exposure-hours"><option value="24" selected>24 hours</option></select><div id="lab-content"></div></main><script src="/monitor.js"></script><script src="/fingerprint-lab.js"></script><script>
window.actions=[]; window.reads=[]; window.base=${JSON.stringify(detail)};
window.pending={};
EGMonitor.attach({api:async(url)=>{
  const host=new URL(url,location.origin).searchParams.get('host'); reads.push(host);
  if(host==='slow.example') return new Promise(resolve=>pending.slow=resolve);
  const value=structuredClone(base);value.host=host;
  if(host==='unknown.example') {value.observation.available=false; value.observation.passed=null;value.observation.blocked=null;}
  return value;
},action:(action,host)=>actions.push({action,host}),canChangeRule:()=>true});
window.events=[{host:'metrics.example',decision:'allowed',at:1800000000},{host:'ads.example',decision:'blocked',at:1799999999}];
EGMonitor.update({events});
</script>`;
const server = http.createServer((req, res) => {
  const name = req.url === '/' ? null : req.url.slice(1);
  if (name && !['app.css', 'workspace.css', 'monitor.js', 'fingerprint-lab.js'].includes(name)) {res.writeHead(404).end();return;}
  res.setHeader('Content-Type', name?.endsWith('.js') ? 'text/javascript' : name?.endsWith('.css') ? 'text/css' : 'text/html; charset=utf-8');
  res.end(name ? fs.readFileSync(path.join(assets, name)) : html);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
fs.mkdirSync(path.join(root, '.cache'), {recursive: true});
const profile = fs.mkdtempSync(path.join(root, '.cache/mac-workspace-'));
const chrome = launch({profile, detached: false, args: ['--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
let checks = 0;
try {
  const {cdp, evaluate} = chrome;
  const {targetId} = await cdp('Target.createTarget', {url: 'about:blank', background: true});
  const session = (await cdp('Target.attachToTarget', {targetId, flatten: true})).sessionId;
  const js = expression => evaluate(session, expression);
  const check = async (expression, message) => {const ok=await js(expression);if(!ok)console.error(await js("document.getElementById('monitor-detail').innerText"));assert.equal(ok, true, message); checks++;};
  await cdp('Page.enable', {}, session);
  await cdp('Emulation.setDeviceMetricsOverride', {width:1440,height:1000,deviceScaleFactor:1,mobile:false}, session);
  await cdp('Page.navigate', {url: `http://127.0.0.1:${server.address().port}/`}, session);
  assert(await waitFor(() => js("document.getElementById('monitor-detail')?.innerText.includes('Would allow')"), 10000));
  await check("document.querySelector('.destination[aria-pressed=true]').dataset.host==='metrics.example'", 'Desktop selects visible first destination');
  await check("document.getElementById('monitor-detail').innerText.includes('Last recording window')", 'Ledger timestamps retain window precision');
  await check("!document.getElementById('monitor-detail').innerText.includes('Observed only')", 'Unknown observation count is not a third zero metric');
  await js("document.querySelector('#monitor-detail .inspector-actions button').click()");
  await check("actions.length===1 && actions[0].action==='block' && actions[0].host==='metrics.example'", 'Action delegates exact host to authenticated controller');
  await js("document.querySelector('[data-filter=blocked]').click()");
  await check("document.querySelectorAll('.destination').length===1 && document.querySelector('.destination').dataset.host==='ads.example'", 'Blocked filter follows recorded evidence');
  await check("document.getElementById('monitor-detail').innerText.includes('ads.example')", 'A filter that hides the selection moves it to the first visible site');
  await js("EGMonitor.update({events:[{host:'day.example',decision:'blocked',at:1799971200,day_only:true}]})");
  await check("!document.querySelector('.destination-record .caption').textContent.includes(':')", 'Day-only records do not fabricate a clock time');
  await js("EGMonitor.update({events:[]})");
  await check("document.getElementById('monitor-detail').innerText.includes('ads.example')", 'Selection survives recent sample eviction');
  const inspect = async host => js(`document.getElementById('monitor-search').value=${JSON.stringify(host)};document.getElementById('monitor-search').dispatchEvent(new Event('input'));document.getElementById('monitor-search-form').dispatchEvent(new Event('submit',{cancelable:true}));`);
  await inspect('old.example');
  assert(await waitFor(() => js("document.querySelector('#monitor-detail h2').textContent==='old.example' && document.querySelector('.policy-decision')"), 1000));
  await check("reads.includes('old.example')", 'Exact lookup reads retained evidence beyond capped list');
  await js("base.policy.reason='Changed saved policy';EGMonitor.refreshSelection()");
  assert(await waitFor(() => js("document.getElementById('monitor-detail').innerText.includes('Changed saved policy')"), 1000));
  await check("reads.filter(host=>host==='old.example').length===2", 'Refresh reloads selected policy independently of sample');
  await inspect('slow.example');
  await inspect('unknown.example');
  await js("pending.slow({...base,host:'slow.example'})");
  await check("document.querySelector('#monitor-detail h2').textContent==='unknown.example'", 'Late response cannot overwrite newer selection');
  await check("[...document.querySelectorAll('.inspector-counts strong')].every(n=>n.textContent==='—')", 'Missing counts remain unknown');
  await cdp('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:true}, session);
  await check("getComputedStyle(document.querySelector('.monitor-destinations')).display==='none'", 'Phone selection opens full-width inspector');
  await js("document.querySelector('.monitor-back').click()");
  await check("getComputedStyle(document.querySelector('.monitor-inspector')).display==='none'", 'Phone inspector has return path');
  await check("document.documentElement.scrollWidth<=innerWidth", 'Phone workspace has no page overflow');
  await js("EGFingerprint.render({fingerprint_lab:{probe_count:1,observation_count:48,configuration:{profiles_per_arm:2,sites:2,rounds:2},context_counts:{top:8},summary:{stable_cross_site:1,stable_across_profiles:1,incomplete:0,inconsistent:0},probes:[{id:'canvas-render',version:1,family:'rendering',status:'MEASURED',contexts_measured:['top'],persistence:'STABLE',cross_profile:'STABLE'}]}})");
  await check("document.querySelector('.lab-table tbody tr').innerText.includes('Stable')", 'Lab renders persistence and probe provenance');
  await js("EGFingerprint.render(null)");
  await check("document.getElementById('lab-content').innerText.includes('This test has not been run yet')", 'Missing lab cannot appear as a measured pass');
  console.log(JSON.stringify({status:'PASS',checks,native:true,live_policy_writes:0}));
} finally {
  await chrome.close();
  await new Promise(resolve => server.close(resolve));
  fs.rmSync(profile, {recursive:true,force:true});
}
