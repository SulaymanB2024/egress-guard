// Isolated native qualification of the offline candidate probe, never loaded
// as a product content script. Synthetic ground truth; public holdout stays separate.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import {fileURLToPath} from "node:url";
import {launch, stockProfile, removeProfile, waitFor} from "./cdp.mjs";
import {installAdProbe} from "../../lab/adlearn/probe.mjs";
const root=fileURLToPath(new URL("../../", import.meta.url));
const image='<svg width="90" height="55" xmlns="http://www.w3.org/2000/svg"><rect width="90" height="55" fill="gray"/></svg>';
const page=`<!doctype html><meta charset=utf-8><title>Local ad learner test</title><style>body{margin:10px}#feed{display:flex;flex-direction:column;gap:10px;width:500px}.card{border:1px solid #888;padding:8px;min-height:80px}.x493,.r238,.g442,.u118,.ad-slot,.first-party{border:1px solid #888;padding:8px;min-height:80px}.pseudo:before{content:"Anzeige";display:block}.pseudo{display:block;width:130px;height:22px}.sentinel{height:50px}nav,article,form{width:400px}nav{height:40px}video{width:180px;height:80px}</style>
<nav><a href="/login">Sign in</a> <a href="/checkout">Checkout</a></nav><main>
<article><h1>Protected main article</h1><p>Editorial information that must remain visible and unchanged.</p><div class="card"><span>Sponsored</span><a href="/aclk">Article reference for ad links</a>${image}</div></article>
<form><label>Search <input type=search></label><button>Search</button></form><video controls></video>
<div id=feed>
<div class=card><a href="/story">Actual organic content</a>${image}</div>
<div class=x493><span><span>Spon</span><span>sored</span></span><a href="/aclk">Known paid placement</a>${image}</div>
<div class=r238><span>S p o n s o r e d</span><a href="/adclick">Another paid placement</a>${image}</div>
<div class=g442><span class=pseudo></span><a href="/aclk">Generated disclosure only</a>${image}</div>
<div class=u118><svg width="120" height="26"><text x="0" y="20">Publicidad</text></svg><a href="/aclk">SVG label paid card</a>${image}</div>
<div class=card><span>Sponsored</span><a href="/editorial">Sponsored scholarship research, an editorial item</a>${image}</div>
<div class=card><span>Sponsored</span><a href="/aclk">Contains functional control</a><button>Buy</button>${image}</div>
<div class=card><span>Sponsored</span><a href="/aclk">Publisher says please disable your ad blocker to continue</a>${image}</div>
<div class=first-party data-ad-slot="native-card"><span>Sponsored</span><a href="/brand">First-party paid card</a>${image}</div>
<div class=ad-slot><span>Advertisement</span></div>
<div style="width:300px;height:250px"><a href="/story3">Organic IAB-sized content</a>${image}</div>
<div class=card><a href="/story2">More organic content</a>${image}</div>
<div class=sentinel>End marker</div></div><div id=shadow-root></div></main><script>const r=document.querySelector("#shadow-root").attachShadow({mode:"open"});r.innerHTML='<div style="display:block;width:400px;height:80px"><span>Sponsored</span><a href="/aclk">Shadow card</a></div>';</script>`;
const server=http.createServer((req,res)=>{res.setHeader('Content-Type','text/html');res.end(page);});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
fs.mkdirSync(path.join(root,".cache"),{recursive:true});
const temp=fs.mkdtempSync(path.join(root,".cache","adlearn-native-"));stockProfile(temp);
const browser=launch({profile:temp,timeout:15000,args:['--window-size=1440,900']});
try{
 const {cdp,evaluate}=browser;
 const {targetId}=await cdp('Target.createTarget',{url:'about:blank'});
 const session=(await cdp('Target.attachToTarget',{targetId,flatten:true})).sessionId;
 await cdp('Page.enable',{},session);await cdp('Page.navigate',{url:`http://127.0.0.1:${server.address().port}/`},session);
 assert.equal(await waitFor(()=>evaluate(session,'document.readyState==="complete"&&!!document.querySelector(".sentinel")'),10000,100),true);
 const {frameTree}=await cdp('Page.getFrameTree',{},session);
 const {executionContextId}=await cdp('Page.createIsolatedWorld',{frameId:frameTree.frame.id,worldName:'adlearn-fixture'},session);
 const run=async(expression)=>{const r=await cdp('Runtime.evaluate',{expression,contextId:executionContextId,returnByValue:true},session);if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);return r.result.value;};
 const scripts=['ad-model.js','ad-model-feed.js','ad-model-dom.js'].map(n=>fs.readFileSync(path.join(root,'browser/core',n),'utf8')).join('\n');
 await run(`${scripts}\n;(${installAdProbe.toString()})({selectors:[],adHosts:[]});true`);
 const before=await run('__adLearnLab.scan()');
 const controls=await run('__adLearnLab.controlSnapshot(true)');
 const truth=await run(`Object.fromEntries(['.x493','.r238','.g442','.u118','.ad-slot','.first-party'].map(sel=>{const n=document.querySelector(sel), r=n.getBoundingClientRect();return [sel,{y:Math.round(r.y+scrollY),h:Math.round(r.height),guard:EGAdModelDOM.authorize(n)}]}))`);
 const ids=[];
 for(const sel of ['.x493','.r238','.u118','.ad-slot','.first-party']){assert.equal(truth[sel].guard,true,sel);const match=before.rows.find(r=>r.b.y===truth[sel].y&&r.b.h===truth[sel].h&&r.guard);assert.ok(match,`candidate ${sel}`);ids.push(match.id);}
 assert.equal(truth['.g442'].guard,false);assert.ok(before.coverage.shadowRoots>=1);assert.ok(before.rows.some(r=>r.shadow&&r.f.disclosureText&&!r.guard));assert.equal(await run('EGAdModelDOM.authorize(document.querySelector("#shadow-root").shadowRoot.firstElementChild)'),false);
 assert.ok(before.rows.some(r=>r.b.y===truth['.g442'].y&&r.f.disclosureGenerated&&!r.guard));
 const initial=await run('({nodes:document.querySelectorAll("*").length,feed:document.querySelector("#feed").getBoundingClientRect().height,tail:document.querySelector(".sentinel").getBoundingClientRect().top})');
 const applied=await run(`__adLearnLab.trial(${JSON.stringify(before.rows.filter(r=>r.guard).map(r=>r.id))})`);
 assert.deepEqual(new Set(applied.applied),new Set(ids)); assert.ok(applied.collapses.every(c=>c.verified));
 const after=await run('({nodes:document.querySelectorAll("*").length,feed:document.querySelector("#feed").getBoundingClientRect().height,tail:document.querySelector(".sentinel").getBoundingClientRect().top})');
 assert.equal(after.nodes,initial.nodes);assert.ok(initial.feed-after.feed>=ids.length*80);assert.ok(initial.tail-after.tail>=ids.length*80);
 assert.deepEqual(await run('__adLearnLab.controlSnapshot()'),controls);
 assert.deepEqual(await run('__adLearnLab.undo()'),{visible:ids.length,total:ids.length});
 assert.equal(await run('document.querySelector("#feed").getBoundingClientRect().height'),initial.feed);
 assert.equal(await run('(()=>{const n=document.querySelector(".x493");n.className="z871";return EGAdModelDOM.authorize(n)})()'),true);
 assert.equal(await run('(()=>{const n=document.querySelector(".z871");n.append(document.createElement("button"));return EGAdModelDOM.authorize(n)})()'),false);
 const guardTimes=await run(`(()=>{const n=document.querySelector(".r238"),times=[];for(let b=0;b<7;b++){const t=performance.now();for(let i=0;i<200;i++)if(!EGAdModelDOM.authorize(n))throw Error("guard veto");times.push((performance.now()-t)/200);}return times.sort((a,b)=>a-b)[3];})()`);
 assert.ok(Number.isFinite(guardTimes));
 console.log(`Guard fixture hot median per candidate: ${guardTimes.toFixed(4)} ms (lab only).`);
 console.log(`PASS native: ${ids.length} corroborated rotating-class/split/SVG/empty-root fixtures collapsed and restored; generated-only shadow, all ${controls.visible} content controls unchanged; mutation veto.`);
}finally{await browser.close();await removeProfile(temp);await new Promise(resolve=>server.close(resolve));}
