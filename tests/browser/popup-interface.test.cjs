"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), vm = require("node:vm");
const {parseHTML, userClick, event} = require("./support/dom-stub.cjs");
const html = fs.readFileSync(path.resolve(__dirname, "../../browser/popup.html"), "utf8");
const wait = () => new Promise(resolve => setImmediate(resolve));
const nowhere = () => new Promise(()=>{});
const url = "https://secure.riverbank.example/enter?code=form-only#private";
const base = {
  site:"riverbank.example",host:"secure.riverbank.example",mode:"standard",
  defaultMode:"standard",compatibilityAvailable:true,compatibilityUntil:0,compatibilityOrigin:new URL(url).origin,
  compatibilityHost:new URL(url).hostname,feedback:"debug",lists:[],requestRules:[],cosmeticRules:[],exceptions:[],
  blocked:[{host:"stats.test",path:"/log",type:"script",count:3,list:"easylist"}],cleaning:{on:true,links:0,cookies:0},
};
async function launch(options={}) {
  const doc=parseHTML(html), calls=[], state={...base,...options.state};
  const page={site:state.site,paused:false,hidden:0,shown:0,protectedRules:[],overbroadRules:[],compatibilityUntil:state.compatibilityUntil};
  const callbacks=new Map(), $=id=>doc.getElementById(id);
  // Native buttons cannot receive keyboard focus while disabled.
  for (const id of ["repair-start","repair-stop"]) {
    const button=$(id), focus=button.focus.bind(button);
    button.focus=()=>{if (!button.disabled && !button.hidden) focus();};
  }
  const chrome={
    runtime:{getManifest:()=>({manifest_version:3,optional_permissions:['nativeMessaging']}),sendMessage:async m=>{
      calls.push(m);
      if(m.type==="popup-state") return options.read ? options.read(state): {...state};
      if(m.type!=="set-compatibility") throw Error("Unexpected change");
      if(options.reject) return {error:"The page changed."};
      if(options.change) return options.change(m);
      state.compatibilityUntil=m.on?Date.now()+600000:0;
      if(!options.noReceipt)page.compatibilityUntil=state.compatibilityUntil;
      return {ok:true,compatibilityUntil:state.compatibilityUntil};
    }},
    tabs:{query:async()=>[{id:7,url,incognito:options.incognito}],sendMessage:async(_id,m)=>{
      if(m.type!=="status")throw Error("unexpected tab write");
      return options.status ? options.status(page) : {...page};
    }},
  };
  const context=vm.createContext({document:doc,chrome,close(){},console,
    setTimeout:(fn,ms)=>{const id=Symbol();callbacks.set(id,{fn,ms});return id;},
    clearTimeout:id=>callbacks.delete(id)});
  for(const [,file] of html.matchAll(/<script src="([^"]+)"/g)) {
    const src=path.resolve(__dirname,"../../browser",file);
    vm.runInContext(fs.readFileSync(src,"utf8"),context,{filename:file});
  }
  await wait();
  const fire=ms=>{const item=[...callbacks.values()].find(x=>x.ms===ms);assert.ok(item,"timer "+ms);item.fn();};
  const click=async id=>{userClick($(id));await wait();};
  return {doc,$,state,page,click,fire,api:context.__EGPopup,calls};
}
test("one-tab repair is opt-in and undoable and never reloads, grants a host, or exposes a signed URL",async()=>{
  const p=await launch();
  await p.api.ready;
  assert.equal(p.$("repair-toggle").hidden,false);
  assert.equal(p.$("repair-panel").hidden,true);
  await p.click("repair-toggle");
  assert.equal(p.$("repair-panel").hidden,false);
  assert.equal(p.$("repair-origin").textContent,base.compatibilityOrigin);
  assert.doesNotMatch(p.$("repair-panel").textContent,/form-only|private|stats.test/);
  assert.equal(p.$("repair-stop").hidden,true);
  await p.click("repair-start");assert.equal(p.$("repair-stop").hidden,false);
  assert.equal(p.doc.activeElement?.id,"repair-stop");
  assert.match(p.$("repair-heading").textContent,/Active until/);
  await p.click("repair-back");
  assert.equal(p.$("repair-notice").hidden,false);
  await p.click("repair-manage");await p.click("repair-stop");
  assert.equal(p.$("repair-start").hidden,false);
  assert.equal(p.doc.activeElement?.id,"repair-start");
  assert.equal(p.$("repair-notice").hidden,true);
  assert.deepEqual(p.calls.filter(x=>x.type!=="popup-state").map(x=>[x.type,x.on,x.tabId]),[["set-compatibility",true,7],["set-compatibility",false,7]]);
});
test("isolation, unsupported sessions, paused sites and incognito don't show the repair option",async()=>{
  for(const opts of [{incognito:true},{state:{compatibilityAvailable:false}},{state:{mode:"isolated"}},
    {state:{requestedMode:"isolated"}},{state:{mode:"noscript"}},{state:{paused:Date.now()+60000}}]){
    const p=await launch(opts);await p.api.ready;assert.equal(p.$("repair-toggle").hidden,true);
  }
});
test("protect existing forms when the worker rejects a stale repair or the document can't confirm",async()=>{
  for(const refusal of [true,false]){
    const p=await launch(refusal?{reject:true}:{noReceipt:true});await p.api.ready;
    await p.click("repair-toggle");await p.click("repair-start");
    if(refusal)assert.equal(p.$("error").textContent,"The page changed.");
    else assert.match(p.$("repair-heading").textContent,/not confirmed/);
    assert.equal(p.calls.filter(m=>m.type==="set-compatibility").length,1);
  }
});
test("a busy page still gives an honest browser state and a path to local diagnostics",async()=>{
  const p=await launch({status:nowhere});p.fire(1400);await p.api.ready;
  assert.equal(p.$("status-word").textContent,"No page reply");
  await p.click("repair-toggle");assert.equal(p.$("repair-start").hidden,true);
  assert.equal(p.$("repair-blocks").hidden,false);await p.click("repair-blocks");
  assert.equal(p.$("panel-blocked").hidden,false);assert.equal(p.$("repair-panel").hidden,true);
});
test("a busy worker can be retried without repeating actions and late responses cannot replace the fresh state",async()=>{
  let oldReply,reads=0;
  const p=await launch({read:s=>++reads===1?new Promise(resolve=>{oldReply=resolve;}):{...s}});
  p.fire(2600);await p.api.ready;
  assert.equal(p.$("read-delay").hidden,false);assert.equal(p.$("repair-toggle").hidden,true);
  await p.click("read-retry");assert.equal(p.$("read-delay").hidden,true);
  oldReply({...base,host:"old.example"});await wait();
  assert.equal(p.$("site").textContent,base.host);
  assert.deepEqual(p.calls.map(m=>m.type),["popup-state","popup-state"]);
});
test("a lost Start or End acknowledgement offers a read-only check and never repeats a change",async()=>{
  for(const on of [true,false]){
    let late;
    const p=await launch({state:{compatibilityUntil:on?0:Date.now()+300000},
      change:()=>new Promise(resolve=>{late=resolve;})});
    await p.api.ready;
    await p.click("repair-toggle");
    await p.click(on?"repair-start":"repair-stop");
    p.fire(4000);await wait();
    assert.equal(p.$("read-delay").hidden,false);
    assert.equal(p.doc.activeElement.id,"read-retry");
    assert.match(p.$("delay-text").textContent,/confirm/);
    p.state.compatibilityUntil=p.page.compatibilityUntil=on?Date.now()+300000:0;
    await p.click("read-retry");
    late({error:"stale acknowledgement"});await wait();
    assert.equal(p.$("error").hidden,true);
    assert.equal(p.$("repair-notice").hidden,!on);
    assert.deepEqual(p.calls.map(m=>m.type),["popup-state","set-compatibility","popup-state"]);
  }
});
test("simultaneous reads start together and a late page cannot lie about which repair is active",async()=>{
  let pageRequest=0,workerRequest=0,respond;
  const p=await launch({read:s=>{workerRequest++;return {...s};},status:page=>++pageRequest===1?new Promise(resolve=>{respond=resolve;}):page});
  assert.equal(workerRequest,1);assert.equal(pageRequest,1);
  p.state.compatibilityUntil=p.page.compatibilityUntil=Date.now()+600000;
  await p.api.render();respond({...p.page,compatibilityUntil:0});await p.api.ready;
  assert.match(p.$("repair-until").textContent,/Site repair until/);
});
