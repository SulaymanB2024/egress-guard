// Real Navigator receiver and realm checks, with isolated Chrome feature states.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {launch, attachWorker, waitFor, waitForBackground} from "../support/cdp.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const option = name => { const index = process.argv.indexOf(name); return index < 0 ? null : process.argv[index + 1]; };
const extension = option("--extension"), output = option("--out");
const chrome = option("--chrome");
assert(extension && output, "Use --extension /built/chrome --out /new/result.json");
const report = {schema: 1, checks: [], cases: [], nativeExecuted: false, qualification: "FAIL",
  scope: "GPC signal and native Navigator branding only; no stealth, worker-shim or fingerprint-resistance claim."};
const fd = fs.openSync(output, "wx", 0o600);
const work = fs.mkdtempSync(path.join(ROOT, ".cache/gpc-native-"));
let browser;
const server = http.createServer((req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.url === "/worker.js") { res.setHeader("Content-Type", "text/javascript"); res.end("onmessage=()=>postMessage({present:'globalPrivacyControl' in navigator,value:navigator.globalPrivacyControl??null})"); }
  else { res.setHeader("Content-Type", "text/html"); res.end("<!doctype html><title>GPC receiver challenge</title>" + (req.url === "/frame" ? "frame" : "<iframe src='/frame'></iframe>")); }
});
const record = (name, ok, detail) => report.checks.push({name, status: ok ? "PASS" : "FAIL", detail});
try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/page`;
  for (const mode of ["native-false", "native-absent"]) for (const arm of ["baseline", "protected"]) {
    const profile = path.join(work, `${mode}-${arm}`); fs.mkdirSync(profile);
    browser = launch({profile, ...(chrome ? {bin: chrome} : {}), detached: false,
      args: ["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
      mode === "native-false" ? "--enable-features=GlobalPrivacyControlApi" : "--disable-features=GlobalPrivacyControlApi"]});
    const version = await browser.cdp("Browser.getVersion"); report.nativeExecuted = true;
    if (arm === "protected") {
      const loaded = await browser.cdp("Extensions.loadUnpacked", {path: path.resolve(extension)});
      const worker = await attachWorker(browser.cdp, loaded.id); assert(worker, "Companion worker missing");
      await waitForBackground(browser, worker.sessionId);
    }
    const target = await browser.cdp("Target.createTarget", {url: "about:blank", background: true});
    const {sessionId} = await browser.cdp("Target.attachToTarget", {targetId: target.targetId, flatten: true});
    await browser.cdp("Page.navigate", {url}, sessionId);
    assert(await waitFor(() => browser.evaluate(sessionId, "document.readyState==='complete'&&document.querySelector('iframe')?.contentWindow?.navigator"), 10000));
    const observation = await browser.evaluate(sessionId, `(async()=>{
      const get=Object.getOwnPropertyDescriptor(Navigator.prototype,'globalPrivacyControl')?.get;
      const brand=Object.getOwnPropertyDescriptor(Navigator.prototype,'userAgent').get;
      const foreign=[{},null,undefined,Navigator.prototype,Object.create(Navigator.prototype),new Proxy(navigator,{})];
      const invalid=foreign.map(value=>{try{Reflect.apply(get||brand,value,[]);return false}catch(error){return error.name==='TypeError'}});
      const other=document.querySelector('iframe').contentWindow.navigator;
      const cross=(()=>{try{return {accepted:true,value:Reflect.apply(get||brand,other,[])}}catch{return {accepted:false}}})();
      const worker=await new Promise((resolve,reject)=>{const w=new Worker('/worker.js');w.onmessage=e=>{w.terminate();resolve(e.data)};w.onerror=()=>reject(Error('worker failed'));w.postMessage('go');setTimeout(()=>reject(Error('worker timeout')),5000)});
      return {present:Boolean(get),value:navigator.globalPrivacyControl??null,configurable:Object.getOwnPropertyDescriptor(Navigator.prototype,'globalPrivacyControl')?.configurable??null,
        own:Object.hasOwn(navigator,'globalPrivacyControl'),invalid,cross,worker,userAgentGetterName:brand.name,
        getterName:get?.name??null,getterLength:get?.length??null,hasPrototype:get?Object.hasOwn(get,'prototype'):null};
    })()`);
    report.cases.push({mode, arm, browser: version.product, ...observation});
    if (arm === "baseline") record(`${mode}: native starting state`, mode === "native-false" ? observation.present && observation.value === false && observation.configurable === true : !observation.present, "Feature flags establish the actual native-false or native-absent control.");
    else {
      record(`${mode}: opt-out signal true without navigator own property`, observation.value === true && !observation.own, "The document gets its extension-defined opt-out signal.");
      record(`${mode}: native invalid-receiver rejection`, observation.invalid.every(Boolean), "Plain, null, undefined, prototype, forged and proxied receivers throw TypeError through native validation.");
      record(`${mode}: genuine cross-realm Navigator accepted`, observation.cross.accepted && observation.cross.value === true, "A real iframe Navigator passes the native brand check.");
      record(`${mode}: getter shape and unrelated native accessor preserved`, observation.getterName === "get globalPrivacyControl" && observation.getterLength === 0 && !observation.hasPrototype && observation.userAgentGetterName === "get userAgent", "No source-string or Function.prototype patch; the native userAgent accessor is unchanged.");
      const baseline = report.cases.find(row => row.mode === mode && row.arm === "baseline");
      record(`${mode}: worker remains explicitly outside shim`, JSON.stringify(observation.worker) === JSON.stringify(baseline.worker), "Workers retain native values; their opt-out mismatch remains an explicit exposure.");
    }
    await browser.close(); browser = null;
  }
  report.qualification = report.checks.every(row => row.status === "PASS") ? "PASS" : "FAIL";
} catch (error) { record("Native challenge completion", false, String(error.message).slice(0, 400)); }
finally {
  if (browser) await browser.close().catch(() => {});
  await new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
  fs.rmSync(work, {recursive: true, force: true});
  fs.writeFileSync(fd, JSON.stringify(report, null, 2) + "\n"); fs.closeSync(fd);
}
console.log(JSON.stringify({qualification: report.qualification, checks: report.checks}));
process.exitCode = report.qualification === "PASS" ? 0 : 1;
