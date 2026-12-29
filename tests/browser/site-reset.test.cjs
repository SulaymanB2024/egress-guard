"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const {randomUUID} = require("node:crypto");
const hosts = require("../../browser/core/hosts.js");
const code = fs.readFileSync(require("node:path").join(__dirname, "../../browser/worker/site-reset.js"), "utf8");
const optional = fs.readFileSync(require("node:path").join(__dirname, "../../browser/worker/optional.js"), "utf8");
const sender = {id: "abc", url: "chrome-extension://abc/site-reset.html?tab=1", tab: {id: 9, incognito: false}, frameId: 0};
function fake({failCache = false} = {}) {
  const tabs = [
    {id: 1, url: "https://www.publisher.example/news", incognito: false},
    {id: 2, url: "https://publisher.example/read", incognito: false},
    {id: 3, url: "https://collector.example/profile", incognito: false},
    {id: 4, url: "https://elsewhere.example", incognito: false},
    {id: 5, url: "https://publisher.example/private", incognito: true},
    {id: 9, url: sender.url, incognito: false},
  ];
  const frameData = new Map([[1, [{frameId:0, documentId:"doc-one", result:{origin:"https://www.publisher.example", origins:["https://collector.example", "https://static.publisher.example", "data:text/plain,hello"]}},
    {frameId:1, documentId:"nested", result:{origin:"https://frame.example", origins:["https://cdn.frame.example"]}}]],
    [2, [{frameId:0, documentId:"doc-two", result:{origin:"https://publisher.example", origins:["https://collector.example"]}}]]]);
  const saved = {}, calls = [];
  const chrome = {runtime:{id:"abc"}, tabs:{get:async id=>tabs.find(t=>t.id===id), query:async()=>tabs.slice(), remove:async ids=>{
    calls.push(["close", [...ids]]); for (let i=tabs.length-1;i>=0;i--)if(ids.includes(tabs[i].id))tabs.splice(i,1);
  },onRemoved:{addListener(){}}}, scripting:{executeScript:async ({target}) => frameData.get(target.tabId) || []}, storage:{session:{
    get:async key=>({[key]:saved[key]}), set:async value=>Object.assign(saved,JSON.parse(JSON.stringify(value))), remove:async key=>delete saved[key],
  }}, webNavigation:{getFrame:async ({tabId})=>frameData.get(tabId)?.find(x=>x.frameId===0)}, browsingData:{remove:async (scope, types)=>{
    calls.push(["remove",JSON.parse(JSON.stringify(scope)),JSON.parse(JSON.stringify(types))]);if(types.cache&&failCache)throw new Error("cache unavailable");
  }}};
  const ctx = vm.createContext({URL, crypto:{randomUUID}, chrome, console, setTimeout,clearTimeout});vm.runInContext(optional,ctx);vm.runInContext(code,ctx);
  const create = () => ctx.EGWorkerSiteReset.create({chrome,hosts,ownUrl:"chrome-extension://abc/"});
  return {create, tabs, frameData, calls, saved};
}
const plan = (r, s=sender) => r.handle({type:"site-reset-plan"},s);
const confirm = (r, token, s=sender) => r.handle({type:"site-reset-confirm",token},s);
const plain = x=>JSON.parse(JSON.stringify(x));

test("only the reset confirmation page can plan or commit a scoped destructive action", async () => {
  const env = fake(), r = env.create();
  assert.match((await plan(r,{...sender,url:"https://publisher.example/site-reset.html?tab=1"})).error,/only/);
  assert.match((await plan(r,{...sender,frameId:1})).error,/only/);
  assert.match((await plan(r,{...sender,url:"chrome-extension://abc/site-reset.html?tab=5"})).error,/regular Chrome/);
  assert.match((await confirm(r,"forged")).error,/review expired/i);
  assert.deepEqual(env.calls,[]);
  const review = await plan(r), restarted = env.create();
  // Chrome's storage can return object keys in a different order.
  const sortKeys = value => Array.isArray(value) ? value.map(sortKeys) : value && typeof value === "object"
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key,sortKeys(value[key])])) : value;
  env.saved["siteReset:9"] = sortKeys(env.saved["siteReset:9"]);
  assert.equal(review.tabs,2);
  assert.deepEqual(plain(review.publisher),["https://publisher.example","https://static.publisher.example","https://www.publisher.example"]);
  assert.deepEqual(plain(review.cache),["https://cdn.frame.example","https://collector.example","https://frame.example","https://publisher.example","https://static.publisher.example","https://www.publisher.example"]);
  assert.deepEqual(env.calls,[],"review can never delete or close anything");
  const result = await confirm(restarted,review.token);
  assert.equal(result.ok,true);
  assert.deepEqual(plain(env.calls),[["close",[1,2]],["remove",{origins:plain(review.publisher)},{cookies:true,localStorage:true,indexedDB:true,serviceWorkers:true,cacheStorage:true,fileSystems:true}],["remove",{origins:plain(review.cache)},{cache:true}]]);
  assert.deepEqual(env.tabs.map(t=>t.id),[3,4,5,9]);
  assert.match((await confirm(restarted,review.token)).error,/review expired/i,"confirmation is one-use");
});

test("a changed document or expanded set of origins requires a new review", async () => {
  const env=fake(),r=env.create(),review=await plan(r);
  env.frameData.get(1)[0].documentId="new-document";
  assert.match((await confirm(r,review.token)).error,/changed/);
  assert.deepEqual(env.calls,[]);
  const next=await plan(r);env.frameData.get(1)[0].result.origins.push("https://new-origin.example");
  assert.match((await confirm(r,next.token)).error,/changed/);
  assert.deepEqual(env.calls,[]);
});

test("failure after closing tabs and removing publisher data is reported without a broad cache fallback", async () => {
  const env=fake({failCache:true}),r=env.create(),review=await plan(r),result=await confirm(r,review.token);
  assert.equal(result.tabsClosed,true);assert.equal(result.siteCleared,true);assert.equal(result.cacheCleared,false);
  assert.match(result.error,/Reset incomplete/);
  assert.equal(env.calls.length,3);
  assert.deepEqual(env.calls[2][1].origins,plain(review.cache));
});
