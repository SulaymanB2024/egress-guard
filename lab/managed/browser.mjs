// Policy-installed browser adapter for the isolated Linux harness, using the
// same CDP and canonical card journeys as the existing lab. It DOES NOT use
// Extensions.loadUnpacked or any permission-feature override.
import fs from "node:fs";
import {launch, attachWorker, waitFor, sleep, stockProfile, removeProfile} from "../../tests/browser/cdp.mjs";

export async function openArm({chrome, profile, server, variant=null}) {
  fs.mkdirSync(profile,{recursive:true});
  stockProfile(profile);
  const browser=launch({bin:chrome,profile,args:[
    "--no-sandbox", // disposable networkless container only; never on owner Chrome
    `--host-resolver-rules=MAP * 127.0.0.1:${server.port}, EXCLUDE localhost, EXCLUDE 127.0.0.1`,
    `--ignore-certificate-errors-spki-list=${server.spki}`,"--no-proxy-server","--disable-quic","--lang=en-US","--window-size=1440,900",
  ],timeout:45000});
  let page, worker;
  const inflight=new Set(), network={sent:0,blocked:0,failed:0};
  const runWorker = async expression => {
    for(let attempt=0;attempt<3;attempt++) {
      if(!worker) worker=await attachWorker(browser.cdp,variant.id,{tries:300});
      if(!worker) throw Error("policy-installed worker unavailable");
      try { return await browser.evaluate(worker.sessionId,expression); }
      catch(error) { worker=null; if(attempt===2) throw error; }
    }
  };
  try {
    const version=(await browser.cdp("Browser.getVersion")).product;
    let install=null;
    if(variant) {
      // Force-install completes independently of page navigation; only the
      // intended packaged admin extension is accepted as ready.
      if(!await waitFor(async()=>await runWorker("typeof __EGBackground")==="object",90000,250)) throw Error("policy companion unavailable");
      await runWorker("__EGBackground.ready.then(()=>true)");
      install=await runWorker(`(async()=>({
        installType:(await chrome.management.getSelf()).installType,
        permission:await chrome.permissions.contains({permissions:["webRequestBlocking"]}),
        engine:typeof globalThis.__EGManagedLab==="object",
        enabled:await chrome.declarativeNetRequest.getEnabledRulesets()
      }))()`);
      if(install.installType!=="admin" || install.permission!==variant.managed || install.engine!==variant.managed ||
          install.enabled.includes("managed-lab-parity")===variant.managed) throw Error("native admin install or build-permission readback failed");
      // The count of active rulesets should also be reported; optional DNR
      // resource admission is still distinct from successful CRX installation.
      install={installType:install.installType,permission:install.permission,engine:install.engine,enabledRulesets:install.enabled.length};
    }
    const {targetId}=await browser.cdp("Target.createTarget",{url:"about:blank"});
    page=(await browser.cdp("Target.attachToTarget",{targetId,flatten:true})).sessionId;
    await browser.cdp("Page.enable",{},page);
    await browser.cdp("Network.enable",{},page);
    browser.on("Network.requestWillBeSent",(p,session)=>{
      if(session===page){ network.sent++; if(!/^(data|blob):/.test(p.request?.url||"")) inflight.add(p.requestId); }
    });
    for(const event of ["Network.responseReceived","Network.loadingFinished"]) browser.on(event,(p,session)=>{
      if(session===page) inflight.delete(p.requestId);
    });
    browser.on("Network.loadingFailed",(p,session)=>{
      if(session!==page)return;
      inflight.delete(p.requestId);
      if(/BLOCKED_BY_CLIENT|NAME_NOT_RESOLVED/.test(p.errorText||"")) network.blocked++; else network.failed++;
    });
    async function visit(url,{until=()=>true,timeout=30000}={}) {
      inflight.clear();
      // Do not treat a previous navigation's resolved promise or timing as
      // the newly requested visit, including consecutive same-URL loads.
      const previous=await browser.evaluate(page,"performance.timeOrigin").catch(()=>null);
      const nav=await browser.cdp("Page.navigate",{url},page);
      const end=Date.now()+timeout;
      let lastHref="",since=Date.now();
      while(Date.now()<end) {
        const state=await browser.evaluate(page,"({href:location.href,origin:performance.timeOrigin,ready:typeof window.__labDone==='object',complete:document.readyState==='complete'})").catch(()=>null);
        if(state&&state.origin!==previous) {
          if(state.href!==lastHref){lastHref=state.href;since=Date.now();}
          if(state.ready&&until(state.href)) {
            const done=await browser.evaluate(page,"Promise.race([window.__labDone,new Promise(r=>setTimeout(()=>r({timeout:true}),15000))])").catch(()=>null);
            if(done) {
              const settle=Date.now()+5000;
              while(inflight.size&&Date.now()<settle) await sleep(20);
              return {...done,inflight:inflight.size};
            }
          }
          if((/^chrome-error:|^chrome-extension:/.test(state.href)&&Date.now()-since>400) ||
            (state.complete&&Date.now()-since>2500&&!(state.ready&&until(state.href)))) {
            return {blocked:/^chrome-error:|^chrome-extension:/.test(state.href)||/ERR_BLOCKED_BY_CLIENT/.test(nav.errorText||""),
              unqualified:!(/^chrome-error:|^chrome-extension:/.test(state.href)||/ERR_BLOCKED_BY_CLIENT/.test(nav.errorText||"")),href:state.href};
          }
        }
        await sleep(100);
      }
      return {timeout:true,unqualified:true,href:lastHref};
    }
    async function clearSiteData(origins,{cache=false}={}) {
      await browser.cdp("Network.clearBrowserCookies",{},page);
      for(const origin of origins) {
        await browser.cdp("Storage.clearDataForOrigin",{origin,storageTypes:"local_storage,indexeddb,cache_storage,service_workers,file_systems,websql"});
      }
      if(cache) await browser.cdp("Network.clearBrowserCache",{},page);
    }
    async function load(url) {
      Object.assign(network,{sent:0,blocked:0,failed:0});
      await browser.cdp("Network.setCacheDisabled",{cacheDisabled:true},page);
      try {
        const done=await visit(url);
        const ms=await browser.evaluate(page,"(performance.getEntriesByType('navigation')[0]||{}).loadEventEnd||null").catch(()=>null);
        return {ms,...network,ok:!done.timeout&&!done.blocked&&!done.unqualified&&!done.inflight&&Number.isFinite(ms)&&ms>0};
      } finally { await browser.cdp("Network.setCacheDisabled",{cacheDisabled:false},page); }
    }
    async function setStrict() {
      if(!variant)throw Error("Strict needs companion");
      const reply=await runWorker(`__EGBackground.handle({type:"set-default-mode",mode:"strict"},
        {id:chrome.runtime.id,url:chrome.runtime.getURL("popup.html")})`);
      if(!reply?.ok)throw Error("Strict policy not confirmed");
    }
    const counts=()=>variant?.managed?runWorker("__EGManagedLab.counts()"):Promise.resolve(null);
    return {version,install,visit,clearSiteData,load,setStrict,counts,close:async()=>{await browser.close();await removeProfile(profile);}};
  } catch(error) { await browser.close();await removeProfile(profile);throw error; }
}

export async function runCard(arm,suite) {
  const cases=[];
  for(const entry of suite.cases) {
    suite.begin(entry);
    let index=0,outcome={},qualified=true;
    for(const step of suite.journey(entry)) {
      if(step.clear) { await arm.clearSiteData(suite.origins(entry),step.clear);continue; }
      suite.step(index++,step.site);
      outcome=await arm.visit(step.visit,{until:step.until});
      if(outcome.timeout||outcome.unqualified||outcome.inflight) qualified=false;
    }
    const verdict=suite.finish(outcome);
    // Null/incomplete observations remain gaps, never wins.
    cases.push({id:verdict.id,tracked:qualified?verdict.tracked:null,qualified:qualified&&verdict.tracked!==null});
  }
  return cases;
}
