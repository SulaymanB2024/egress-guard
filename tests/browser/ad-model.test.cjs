const test = require('node:test');
const assert = require('node:assert/strict');
const M = require('../../browser/core/ad-model.js');
const D = require('../../browser/core/ad-model-dom.js');
const F = require('../../browser/core/ad-model-feed.js');

const features = (...keys) => Object.fromEntries(M.FEATURES.map(k => [k, keys.includes(k)]));

test('disclosures are complete normalized words, including split letters and multiple languages', () => {
  for (const s of ['Sponsored', ' S p o n s o r e d ', 'Spon\u200bsored', 'Ａｄ', 'Anzeige', 'Publicidad', 'publicité', '광고', 'Advertisement', 'Sponsored content']) assert.equal(M.disclosure(s), true, s);
  for (const s of ['Sponsored research by the university', 'ADHD', 'road', 'A sponsored article discusses ads', 'sponsored? policy', '', null, 'z'.repeat(101)]) assert.equal(M.disclosure(s), false, s);
});

test('dedicated resource and click-through signals use URL components, not substring accidents', () => {
  const base = 'https://news.example/';
  assert.equal(M.clickThrough('/aclk?x=1', base), true);
  assert.equal(M.clickThrough('https://www.googleadservices.com/aclk?adurl=x', base), true);
  assert.equal(M.clickThrough('https://trc.taboola.com/trc/go', base), true);
  assert.equal(M.supplyResource('https://ad.doubleclick.net/slot', base, true), true);
  for (const u of ['https://example.com/?q=doubleclick.net', 'https://doubleclick.net.example/slot', 'https://content.example/ads/article', 'https://example.com/?adurl=help', 'javascript:alert(1)']) {
    assert.equal(M.clickThrough(u, base), false); assert.equal(M.supplyResource(u, base), false);
  }
  assert.equal(M.supplyResource('https://widgets.outbrain.com/embed', base, true), false);
});

test('model ranking resists malformed model data and is separate from corroboration', () => {
  const m = {schema:1, kind:'logistic', features:[...M.FEATURES], weights:M.FEATURES.map(k => k==='disclosureText'?2:0),intercept:-1,threshold:.8};
  assert.ok(Math.abs(M.score(features('disclosureText'),m)-1/(1+Math.exp(-1))) < 1e-12);
  assert.equal(M.score(features('disclosureText'),{...m,weights:[Infinity]}),null);
  for (const f of [features('disclosureText'),features('iabSize'),features('slotMarker'),features('externalFrame'),features('peerCard','media','link')]) assert.equal(M.corroborated(f),false);
  assert.equal(M.corroborated(features('disclosureText','adClick')),true);
  assert.equal(M.corroborated(features('slotMarker','adFrame')),true);
  assert.equal(M.corroborated(features('slotMarker','disclosureText','emptyBox')),true);
});

// Minimal DOM shape, deliberately not a browser/layout substitute. Native
// controls, layout collapse, generated labels and undo are also tested in Chrome.
const doc = {location:{href:'https://public.example/'},activeElement:null};
function element(tag, attrs = {}, ...children) {
  const node = {nodeType:1, localName:tag, isConnected:true, ownerDocument:doc, getAttribute:k=>attrs[k] ?? null, hasAttribute:k=>Object.hasOwn(attrs,k), children:[],childNodes:[]};
  node.childNodes=children.map(c=>typeof c==='string'?{nodeType:3,nodeValue:c}:c);
  node.children=node.childNodes.filter(c=>c.nodeType===1);
  node.childElementCount=node.children.length;
  node.contains=x=>node===x||node.children.some(c=>c.contains(x));
  for (const child of node.children) child.parentElement=node;
  return node;
}
function mount(n, ancestor = 'main') { doc.body=element('body',{},element(ancestor,{},n)); doc.activeElement=doc.body; return n; }
const ad = (...extra) => element('div',{'class':'placement-card'},element('span',{},element('span',{},'Spon'),element('span',{},'sored')),element('a',{href:'/aclk'},'A paid placement'),...extra);

test('candidate gate permits corroborated small ad shell but not ordinary cards or unknown frames', () => {
  assert.equal(D.authorize(mount(ad())),true);
  assert.equal(D.authorize(mount(element('div',{'class':'ad-slot'},element('span',{},'Advertisement')))),true);
  assert.equal(D.authorize(mount(element('div',{'class':'ad-slot'},element('span',{},'Advertisement'),element('div',{},'Keep this editorial text')))),false);
  assert.equal(D.authorize(mount(element('div',{'class':'ad-slot'},element('span',{},'Advertisement'),element('img',{src:'/editorial.jpg'})))),false);
  assert.equal(D.authorize(mount(element('div',{'data-ad-slot':'native-ad'},element('span',{},'Sponsored'),element('a',{href:'/brand'},'Paid card'),element('img',{src:'/brand.png'})))),true);
  assert.equal(D.authorize(mount(element('div',{},element('span',{},'Sponsored'),element('a',{href:'/articles/sponsor-research'},'Editorial story')))),false);
  assert.equal(D.authorize(mount(element('div',{'class':'ad-slot'},element('iframe',{src:'https://googleads.g.doubleclick.net/pagead/ads'})))),true);
  assert.equal(D.authorize(mount(ad(element('iframe',{src:'https://video.example/watch'})))),false);
});

test('content protection is fail closed for essential DOM, nested controls, large and private contexts', () => {
  for (const child of [element('h1',{},'Primary headline'),element('form',{},element('input')),element('video'),element('nav'),element('button',{},'Buy'),element('a',{href:'/checkout'},'Checkout'),element('p',{},'Main article text '.repeat(100)),element('div',{},'Long editorial body '.repeat(100)),element('div',{},'Please disable your ad blocker to continue'),element('custom-player')]) assert.equal(D.authorize(mount(ad(child))),false,child.localName);
  for (const ancestor of ['article','nav','form','header','footer','dialog']) assert.equal(D.authorize(mount(ad(),ancestor)),false,ancestor);
  const huge=mount(ad(...Array.from({length:80},()=>element('span',{},'x')))); assert.equal(D.inspect(huge).safe,false);
  const focus=mount(ad()); doc.activeElement=focus.children[1]; assert.equal(D.authorize(focus),false); doc.activeElement=doc.body;
  assert.equal(D.sensitivePage('https://example.com/account/profile'),true);
  assert.equal(D.sensitivePage('https://mail.example.com/'),true);
  assert.equal(D.sensitivePage('https://example.com/news'),false);
});

const now = Date.parse('2026-12-05T18:00:00Z');
const rule={id:'adlearn-0123456789abcdef01234567',tier:'T1',guard:'paid-shell-v1',selector:'div[data-testid="paid-card"]',evidence:{reviewed:true,days:8,matches:10,first:'2026-11-28',last:'2026-12-05'}};
const qualification={provenance:'human-reviewed-public-holdout',sites:3,positives:59,falsePositives:0,unknown:0};
const feed={schema:1,qualification,sites:{'public.example':[rule]}};
const enabled={learning:true,cosmetic:true,paused:false,off:false,now};
test('exact host and explicitly qualified T1 only, never default-on or training evidence', () => {
  assert.deepEqual(F.forHost(feed,'public.example'),[]);
  assert.equal(F.forHost(feed,'public.example',enabled).length,1);
  for(const host of ['sub.public.example','public.example.evil.test','PUBLIC.EXAMPLE','example','127.0.0.1'])assert.deepEqual(F.forHost(feed,host,enabled),[]);
  for(const opts of [{learning:false},{cosmetic:false},{paused:true},{off:true},{allowedIds:[rule.id]},{now:Date.parse('2026-12-10T00:00:00Z')}]) assert.deepEqual(F.forHost(feed,'public.example',{...enabled,...opts}),[]);
  for(const q of [{positives:58},{sites:2},{falsePositives:1},{unknown:1},{provenance:'weak-label'}])assert.deepEqual(F.forHost({...feed,qualification:{...qualification,...q}},'public.example',enabled),[]);
  for(const r of [{tier:'T0'},{guard:'arbitrary'},{selector:'main'},{selector:'div.foo,main'},{selector:'div:has(a)'},{id:'x'},{evidence:{...rule.evidence,days:7}},{evidence:{...rule.evidence,matches:7}}])assert.deepEqual(F.forHost({...feed,sites:{'public.example':[{...rule,...r}]}},'public.example',enabled),[]);
});

test('selector grammar excludes dynamic IDs, broad and unsupported syntax', () => {
  for (const s of ['div.ad-card','li[data-component="sponsored-card"]','aside#bannerSlot','td.ad_slot']) assert.equal(F.validSelector(s),true,s);
  for (const s of ['div','*','main.foo','div.abcdef012345','div#ad_123456','div[style="display"]','div.foo > a','div.foo,div.bar','div.foo:has(span)','div.foo\\2c','div[data-testid="user@example.com"]']) assert.equal(F.validSelector(s),false,s);
});
