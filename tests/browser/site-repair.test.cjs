"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const hosts = require("../../browser/core/hosts.js");
const source = fs.readFileSync(path.resolve(__dirname,"../../browser/worker/messages.js"), "utf8");
const OWN = "chrome-extension://fixture/";
const BASE = "https://accounts.riverbank.example", URL1 = BASE + "/signin?ticket=never-store-me#fragment";
const POP = {id:"fixture",url:OWN+"popup.html"}, tab = {id:7,url:URL1};
const copy = value => JSON.parse(JSON.stringify(value));
const event = () => {
  const all = [];
  return {addListener:f=>all.push(f), fire:(...args)=>Promise.all(all.map(f=>f(...args)))};
};
function open(session={}, options={}) {
  const seen=[], live={...tab,...options.tab};
  let time=1700000000000, reads=0, writes=0;
  const chrome = {
    runtime:{id:"fixture",onMessage:event()},
    tabs:{onRemoved:event(), onUpdated:event(),onReplaced:event(),
      get:async ()=>({...live}),sendMessage:async(id,m,frame)=>{
        seen.push(copy({id,m,frame}));
        if(options.ack) return options.ack(m,live);
        return {...m,ok:true};
      }},
    storage:{session:{get:async (key)=>{reads++; options.onRead?.(); if(options.readError)throw Error("read");return {[key]:session[key]};},
      set:async data=>{writes++; if(options.writeError)throw Error("write");Object.assign(session,copy(data));}}},
  };
  const context = {URL,setTimeout,clearTimeout,Date:{now:()=>time},EGWorkerConsent:{TYPES:new Set()}};
  vm.runInNewContext(source,context);
  let queue=Promise.resolve();
  const api=context.EGWorkerMessages.create({chrome,hosts,OWN,knownTabs:new Map(),pol:{loaded:true,restoredSessions:true},
    serial:f=>(queue=queue.then(f,f)), store:{activeFor:()=>({cosmeticRules:[{id:"manual"}]})},
    shared:{genericOff:new Set()},importedCosmetic:{forHost:async()=>[{id:"curated"}]},dnr:{EMBEDS:[]},
    cleaningOn:()=>true,pausedUntil:()=>options.paused,isolationSelected:()=>options.isolated,modeFor:()=>options.mode||"standard"});
  return {chrome,seen,live,now:()=>time,move:ms=>{time+=ms;},reads:()=>reads,writes:()=>writes,
    set:(on=true,fields={},sender=POP)=>api.handle({type:"set-compatibility",tabId:7,tabUrl:URL1,on,...fields},sender),
    page:(url=URL1,id=7,type="page-rules",frameId=0)=>api.handle({type},{id:"fixture",tab:{id,url},url,frameId})};
}

test("top frame gets the bounded hint on both channels and every existing protection survives",async()=>{
  const store={},w=open(store);
  const first=await w.set(true,{minutes:99999,compatibilityUntil:Infinity});
  assert.equal(first.compatibilityUntil,w.now()+600000);
  assert.equal(first.compatibilityHost,"accounts.riverbank.example");
  assert.equal(first.compatibilityOrigin,BASE);
  assert.deepEqual(w.seen[0].frame,{frameId:0});
  assert.equal(w.seen[0].id,7);
  assert.equal(w.seen[0].m.type,"compatibility-changed");
  assert.doesNotMatch(JSON.stringify([store,w.seen]),/ticket|never-store-me|fragment|signin/);
  const page=await w.page(BASE+"/pay");
  assert.equal(page.generic,true);assert.equal(page.rules[0].id,"manual");assert.equal(page.scoped[0].id,"curated");
  assert.equal(page.compatibilityUntil,first.compatibilityUntil);
  const guards=await w.page(BASE+"/other",7,"guard-config");
  assert.equal(guards.clean,true);assert.equal(guards.mode,"standard");assert.equal(guards.compatibilityUntil,first.compatibilityUntil);
  w.move(10000);assert.equal((await w.set()).compatibilityUntil,first.compatibilityUntil);
  assert.equal(w.reads(),1);
  const restored=open(store);
  assert.equal((await restored.page()).compatibilityUntil,first.compatibilityUntil);
  assert.equal((await restored.set(false)).compatibilityUntil,0);
  assert.equal(restored.seen.at(-1).m.compatibilityUntil,0);
  assert.equal((await open(store).page()).compatibilityUntil,undefined);
});
test("no other tab, port, protocol, subdomain, frame or page-sent message can use this repair",async()=>{
  const w=open();await w.set();
  for(const dest of [BASE+":8443/",BASE.replace("accounts","other"),BASE.replace("https","http"),"https://user@accounts.riverbank.example",BASE+".","https://accounts.riverbank.example.hostile.example/"])
    assert.equal((await w.page(dest)).compatibilityUntil,undefined);
  assert.equal((await w.page(URL1,8)).compatibilityUntil,undefined);
  assert.equal((await w.page(URL1,7,"page-rules",3)).compatibilityUntil,undefined);
  for(const sender of [{...POP,url:URL1,tab,frameId:0},{...POP,url:OWN+"popup.html.fake"},{...POP,frameId:1},{...POP,id:"other"}])
    assert.ok((await w.set(false,{},sender)).error);
  assert.equal(w.seen.length,1);
});
test("leaving the origin while a waking worker reads a saved repair cancels it",async()=>{
  const store={};
  await open(store).set();
  let changed;
  const worker=open(store,{onRead:()=>{changed=worker.chrome.tabs.onUpdated.fire(7,{url:"https://payments.example/"});}});
  await worker.page();
  await changed;
  assert.equal((await worker.page()).compatibilityUntil,undefined);
  assert.equal((await open(store).page()).compatibilityUntil,undefined);
});
test("a closed, replaced or navigated tab never inherits its old repair on returning",async()=>{
  for(const how of ["onUpdated","onRemoved","onReplaced"]){
    const store={},w=open(store);await w.set();
    await w.chrome.tabs.onUpdated.fire(7,{url:BASE+"/two"});
    assert.ok((await w.page()).compatibilityUntil);
    if(how==="onUpdated")await w.chrome.tabs.onUpdated.fire(7,{url:"https://pay.riverbank.example"});
    else if(how==="onRemoved")await w.chrome.tabs.onRemoved.fire(7);
    else await w.chrome.tabs.onReplaced.fire(33,7);
    assert.equal((await w.page()).compatibilityUntil,undefined);
    assert.equal((await open(store).page()).compatibilityUntil,undefined);
  }
});
test("exact timeout and clocks moving backward cancel the hint; messages stay cheap",async()=>{
  for(const shift of [600000,-1]){
    const store={},w=open(store);
    await w.set();
    for(let i=0;i<200;i++)assert.ok((await w.page()).compatibilityUntil);
    assert.equal(w.reads(),1);assert.equal(w.writes(),1);
    w.move(shift);assert.equal((await w.page()).compatibilityUntil,undefined);
    assert.equal((await open(store).page()).compatibilityUntil,undefined);
  }
});
test("denied, stale and unsupported requests never change policy or write tab state",async()=>{
  for(const opts of [{tab:{incognito:true}},{tab:{discarded:true}},{tab:{url:BASE+"/new"}},{tab:{pendingUrl:BASE+"/other"}},
    {paused:true},{mode:"relaxed"},{mode:"noscript"},{mode:"unknown"},{isolated:true},{readError:true},{writeError:true}]){
    const data={},w=open(data,opts);assert.ok((await w.set()).error);assert.deepEqual(data,{});assert.equal(w.seen.length,0);
  }
  for(const fields of [{tabId:-1},{tabId:1.2},{on:"yes"},{tabUrl:"https://user@accounts.riverbank.example"},{tabUrl:"file:///private"},{tabUrl:"http://riverbank.example"}]){
    const w=open();assert.ok((await w.set(true,fields)).error);assert.equal(w.writes(),0);
  }
});
test("lost or mismatched acknowledgements roll back and never reload an in-progress form",async()=>{
  for(const ack of [()=>null,()=>{throw Error("gone");},m=>({...m,ok:true,compatibilityOrigin:"https://sub.example"}),(m,t)=>{t.url=BASE+"/new";return {...m,ok:true};}]){
    const data={},w=open(data,{ack});assert.ok((await w.set()).error);
    assert.equal(w.seen.at(-1).m.compatibilityUntil,0);assert.equal((await open(data).page()).compatibilityUntil,undefined);
  }
});
test("a corrupt or overlong saved lease never reaches the page",async()=>{
  const good={id:7,origin:BASE,started:1700000000000,until:1700000600000};
  for(const patch of [{started:"invalid"},{started:null},{until:good.until+1},{id:-7},{origin:URL1},{origin:"http://accounts.riverbank.example"}])
    assert.equal((await open({tabCompatibilityV1:[{...good,...patch}]}).page()).compatibilityUntil,undefined);
});
