const test = require('node:test');
const assert = require('node:assert/strict');

const captured = (settledTop) => ({audit: {settledTop, bottomReached: true}});

test('older light-text captures still have open-root control counts', async () => {
  const {comparison, lossFlags} = await import('../../lab/cosmetic/metrics.mjs');
  const old = {text: 1000, mainText: 900, nav: 10, search: 1, forms: 1, signIn: 1, cart: 0, headings: 8, articles: 2};
  const after = {...old, text: 950, composedText: 2100, shadowText: 1150, nav: 16, localNav: 10,
    lightControls: {...old, search: 0, forms: 0, signIn: 0}};
  const configs = {chrome: captured(old), 'standard-before': captured(old), 'standard-after': captured(after)};
  const {basis, metrics} = comparison(configs);
  assert.equal(basis, 'light text / open-root controls');
  assert.equal(metrics[2].comparedText, 950);
  assert.equal(metrics[2].nav, 10);
  assert.equal(metrics[2].search, 1);
  assert.deepEqual(lossFlags(configs), []);
  configs['standard-after'] = captured({...after, search: 0, text: 500});
  assert.deepEqual(lossFlags(configs), ['text below Chrome', 'search absent']);
});

test('unavailable, obstructed and unscrolled pages do not qualify as measured zeros', async () => {
  const {qualified} = await import('../../lab/cosmetic/metrics.mjs');
  const good = captured({text: 1200});
  assert.equal(qualified(good), true);
  assert.equal(qualified({...good, refused: 'Visible verification'}), false);
  assert.equal(qualified({...good, visualIssue: 'Gray cover'}), false);
  assert.equal(qualified({audit:{...good.audit,bottomReached:false}}), false);
  assert.equal(qualified({audit:{...good.audit,settledPolicy:{observed:true,ready:false}}}), false);
});

test('matched bounded samples require the same screen count and ready companion in both Standard arms', async () => {
  const {matchedSample, qualified} = await import('../../lab/cosmetic/metrics.mjs');
  const a = {audit:{screenLimit:8, sampleComplete:true, bottomReached:false, settledPolicy:{observed:true, ready:true}}};
  const configs = {chrome:a, 'standard-before':a, 'standard-after':a};
  assert.equal(matchedSample(configs), true);
  assert.equal(qualified(a), false);
  assert.equal(matchedSample({...configs, 'standard-after':{audit:{...a.audit, screenLimit:5}}}), false);
  assert.equal(matchedSample({...configs, 'standard-after':{...a, visualIssue:'Consent prompt'}}), false);
  assert.equal(matchedSample({...configs, 'standard-after':{audit:{...a.audit, settledPolicy:{observed:false}}}}), false);
  assert.equal(matchedSample({...configs, 'standard-after':{...a, sameRoute:false}}), false);
  const canonical={...a,sameRoute:false,finalHost:'example.com',finalPath:'/canonical-recipe',queryPreserved:true,reviewedCanonicalRoute:true};
  const redirected={chrome:canonical,'standard-before':canonical,'standard-after':canonical};
  assert.equal(matchedSample(redirected),true);
  assert.equal(matchedSample({...redirected,'standard-after':{...canonical,finalPath:'/another-recipe'}}),false);
  assert.equal(matchedSample({'standard-before':a, 'standard-after':a}, ['standard-before','standard-after']), true);
});

test('the audit uses visible rejection or an applied GPC acknowledgement only', async () => {
  const {rejectConsent} = await import('../../lab/cosmetic/dom.mjs');
  const {runInNewContext} = require('node:vm');
  const resolve = (message, label, hostname) => {
    const panel = {innerText:message, checkVisibility:()=>true, querySelectorAll:()=>[button]};
    const button = {innerText:label, parentElement:panel, checkVisibility:()=>true, getAttribute:()=>null,
      getBoundingClientRect:()=>({x:20,y:20,width:80,height:40}), contains:e=>e===button};
    const doc = {location:{hostname},querySelectorAll:s=>s.startsWith('button')?[button]:[panel], elementFromPoint:()=>button};
    return runInNewContext(`(${rejectConsent.toString()})()`, {document:doc,innerWidth:1440,innerHeight:900});
  };
  assert.equal(resolve('Cookie preferences. Reject optional cookies.', 'Reject all').label, 'Reject all');
  assert.equal(resolve('GPC Detected. We have automatically applied your opt-out preferences.', 'Close').label, 'Close');
  assert.equal(resolve('Global Privacy Control detected. Your global privacy control preference has been honored. You have been automatically opted out.', '×').label, '×');
  const app = 'Bring Rotten Tomatoes with You & Discover Something Fresh\nUse the RT app on your phone to read reviews, see scores, and build watchlists anywhere.';
  assert.equal(resolve(app, '×', 'www.rottentomatoes.com').kind, 'publisher app prompt');
  assert.equal(resolve(app, '×', 'example.com'), null);
  assert.equal(resolve('Choose your local station', '×', 'www.npr.org').kind, 'publisher station/donation notice');
  assert.equal(resolve('Put your donation to work. Donate Now', '×', 'www.npr.org').kind, 'publisher station/donation notice');
  assert.equal(resolve('Choose your local station', '×', 'example.com'), null);
  const panel={innerText:app,checkVisibility:()=>true,querySelectorAll:()=>[button]};
  const button={innerText:'×',parentElement:panel,checkVisibility:()=>true,getAttribute:()=>null,getBoundingClientRect:()=>({x:20,y:20,width:40,height:40})};
  const host={}, shadow={mode:'open',host,querySelectorAll:s=>s==='*'?[]:s.startsWith('button')?[button]:[panel],elementFromPoint:()=>button};
  host.shadowRoot=shadow;panel.getRootNode=()=>shadow;
  const doc={location:{hostname:'www.rottentomatoes.com'},querySelectorAll:s=>s==='*'?[host]:[],elementFromPoint:()=>host};
  assert.equal(runInNewContext(`(${rejectConsent.toString()})()`,{document:doc,innerWidth:1440,innerHeight:900}).kind,'publisher app prompt');
  assert.equal(resolve('Legal terms and privacy. Agree to collection and use of cookies.', 'Agree'), null);
  assert.equal(resolve('Verify you are human to continue. Cookies.', 'Reject all'), null);
  assert.equal(resolve('Cookie preferences', 'Accept all'), null);
});
