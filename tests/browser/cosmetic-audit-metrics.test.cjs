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
});
