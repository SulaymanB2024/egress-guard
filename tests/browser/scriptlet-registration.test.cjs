const test = require("node:test");
const assert = require("node:assert/strict");
const {create} = require("../../browser/worker/scriptlets.js");
const copy = v => structuredClone(v);
const site = {id:"eg-sl-" + "a".repeat(20), site:"example.test", file:"scriptlets/example-new.js",
  matches:["*://*.example.test/*"], excludeMatches:["*://mail.example.test/*"], allFrames:false};
const old = {...site, id:"eg-sl-" + "b".repeat(20)};
function chrome(initial = []) {
  const registrations = new Map(initial.map(r => [r.id,r])), calls = [];
  const api = {scripting:{
    async getRegisteredContentScripts(){return copy([...registrations.values()]);},
    async registerContentScripts(rules){calls.push(["add",rules.map(r=>r.id)]);for(const r of rules){assert.ok(!registrations.has(r.id));registrations.set(r.id,copy(r));}},
    async unregisterContentScripts({ids}){calls.push(["remove",ids]);for(const id of ids)registrations.delete(id);}
  },storage:{onChanged:{addListener(fn){api.changed=fn;}}}};
  return {api,registrations,calls};
}
test("per-site MAIN/document_start registration, stale files pruned, no startup rewrites",async()=>{
  const C=chrome([{id:"other-owner",world:"ISOLATED"},{id:old.id,world:"MAIN"}]);
  let off = new Set();let reads=0;
  const worker=create({chrome:C.api,imported:[site],offSites:async()=>{reads++;return off;}});
  const initial=await worker.sync();
  assert.deepEqual(initial,{available:true,registered:3,off:0});
  assert.ok(C.registrations.has("other-owner"));
  assert.ok(!C.registrations.has(old.id));
  const r=C.registrations.get(site.id);
  assert.equal(r.world,"MAIN");assert.equal(r.runAt,"document_start");
  assert.equal(r.allFrames,false);assert.equal(r.persistAcrossSessions,true);
  assert.deepEqual(r.matches,site.matches);assert.deepEqual(r.excludeMatches,site.excludeMatches);
  assert.equal(C.registrations.get("eg-youtube").allFrames,true);
  const before=C.calls.length;
  await worker.sync();
  assert.equal(C.calls.length,before);
  assert.equal(reads,2);
  off=new Set(["example.test","youtube.com"]);
  await worker.sync();
  assert.deepEqual([...C.registrations.keys()],["other-owner"]);
  off=new Set();
  await worker.sync();
  assert.ok(C.registrations.has(site.id));
});
test("registration readback mismatch is reported, not silently confirmed",async()=>{
  const C=chrome();
  C.api.scripting.registerContentScripts=async()=>{};
  const worker=create({chrome:C.api,imported:[site],offSites:async()=>new Set()});
  assert.match((await worker.sync()).error,/confirm/);
});
