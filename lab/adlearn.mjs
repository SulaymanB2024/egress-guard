#!/usr/bin/env node
// Local, bounded, resumable corpus/trial runner. Uses only the public fixed
// lab sample, fresh stock headless Chrome profiles, and the pinned cached list.
// This is NOT the real-site lane's runner, nor is it loaded by the extension.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {createRequire} from "node:module";
import {launch, stockProfile, removeProfile, DEFAULT_CHROME, sleep} from "../tests/browser/cdp.mjs";
import {setUpCompanion} from "./lib/browser.mjs";
import {SAMPLE, freeGB, refusal} from "./lib/realsites.mjs";
import {FILTER_LISTS, readCachedFilter} from "../scripts/build-browser.mjs";
import {reference} from "./cosmetic/reference.mjs";
import {installAdProbe} from "./adlearn/probe.mjs";
const require = createRequire(import.meta.url);
const {siteOf} = require("../browser/core/hosts.js");
const M = require("../browser/core/ad-model.js"), D = require("../browser/core/ad-model-dom.js");
const root = fileURLToPath(new URL("../", import.meta.url)), sample = JSON.parse(fs.readFileSync(SAMPLE, "utf8"));
const defaults = [5,7,9,14,17,23,31,34,36,51,52,53,54,55,59,60];
const sha = b => crypto.createHash("sha256").update(b).digest("hex");
const localDay = () => new Date().toLocaleDateString("sv-SE");
const source = ["ad-model.js", "ad-model-feed.js", "ad-model-dom.js"].map(n => fs.readFileSync(path.join(root,"browser/core",n),"utf8")).join("\n");
const fileHash = file => sha(fs.readFileSync(file));
const atomic = (file, body) => { const tmp=`${file}.${process.pid}.tmp`; fs.writeFileSync(tmp,body,{mode:0o600}); fs.renameSync(tmp,file); };
function args(argv) {
  const o = {extension: null, out: null, model: null, ocr: null, chrome: DEFAULT_CHROME, phase: "collect", sites: defaults, settle: 1800, timeout: 16000, scrolls: 2};
  for (let i=0;i<argv.length;i++) { const a=argv[i].slice(2), v=argv[++i]; if (!v || !(a in o)) throw new Error(`unknown/missing --${a}`); o[a]=a==="sites" ? v==="all" ? Array.from({length:sample.sites.length},(_,i)=>i+1) : v.split(",").map(Number) : ["settle","timeout","scrolls"].includes(a) ? Number(v) : v; }
  if (!o.out || !o.extension || !fs.existsSync(path.join(o.extension,"manifest.json")) || !["collect","trial"].includes(o.phase) || o.phase==="trial" && !o.model || o.sites.some(x=>!Number.isInteger(x)||x<1||x>sample.sites.length) || !(o.settle>=1000&&o.settle<=12000&&o.timeout>=10000&&o.timeout<=45000&&Number.isInteger(o.scrolls)&&o.scrolls>=0&&o.scrolls<=4)) throw new Error("Need --out DIR --extension UNPACKED [--sites 1,2,...|all] [--phase collect|trial --model FILE] [--settle MS] [--scrolls N]");
  o.out = path.resolve(o.out); o.extension=path.resolve(o.extension); o.sites=[...new Set(o.sites)];
  // Never write a real corpus into tracked source or a distribution folder.
  const relative=path.relative(root,o.out); if (!relative.startsWith("..") && !relative.split(path.sep).some(p=>p==="local-data"||p===".cache")) throw new Error("Corpus must be outside the repository or under its ignored local-data/.cache");
  if(o.ocr){o.ocr=path.resolve(o.ocr);if(!fs.existsSync(o.ocr)||!fs.statSync(o.ocr).isFile())throw new Error("--ocr must be locally compiled learn/ads/ocr.swift");}
  if (o.model) {o.model=JSON.parse(fs.readFileSync(o.model,"utf8")); if (!M.validModel(o.model)) throw new Error("Invalid feature/model schema");}
  return o;
}
const resKey = s => {try {const u=new URL(s);return `${u.origin}${u.pathname}`;}catch{return "";}};
async function visit(o, url, arm, ref, photoDir, sampleId) {
  if (freeGB(o.out)<5) throw new Error("Disk below 5 GB; stopped before new browser");
  const profile=fs.mkdtempSync(path.join(o.out,"profile-")); stockProfile(profile);
  const browser=launch({bin:o.chrome,profile,args:["--window-size=1440,900","--lang=en-US"],timeout:30000});
  let before=null, after=null, selected=[], outcome=null, controlsBefore=null, controlsAfter=null, restored=null;
  try {
    const {cdp,on,evaluate}=browser;
    if (arm!=="chrome") await setUpCompanion(browser,o.extension,"standard",[]);
    const {targetId}=await cdp("Target.createTarget",{url:"about:blank"});
    const session=(await cdp("Target.attachToTarget",{targetId,flatten:true})).sessionId;
    const {frameTree}=await cdp("Page.getFrameTree",{},session); const mainFrame=frameTree.frame.id;
    let main=null, loaded=false; const requests=new Map(), failures=new Set();
    on("Network.requestWillBeSent",(p,s)=>{if(s!==session)return;if(requests.size<12000&&/^(Document|Image|Media|Other)$/.test(p.type||""))requests.set(p.requestId,resKey(p.request.url));});
    on("Network.loadingFailed",(p,s)=>{if(s!==session)return;const k=requests.get(p.requestId);if(k&&/BLOCKED|NAME_NOT_RESOLVED|CONNECTION_(?:REFUSED|RESET)/.test(p.errorText||""))failures.add(k);requests.delete(p.requestId);});
    on("Network.loadingFinished",(p,s)=>{if(s===session)requests.delete(p.requestId);});
    on("Network.responseReceived",(p,s)=>{if(s===session&&p.type==="Document"&&p.frameId===mainFrame)main={status:p.response.status,responded:true};});
    on("Page.loadEventFired",(_,s)=>{if(s===session)loaded=true;});
    await cdp("Page.enable",{},session);await cdp("Network.enable",{},session);
    const nav=await cdp("Page.navigate",{url},session); const deadline=Date.now()+o.timeout;
    while(!loaded&&Date.now()<deadline)await sleep(150);
    await sleep(o.settle);
    const page=await evaluate(session,"({url:location.href,title:document.title,state:document.readyState})");
    const final=new URL(page.url), start=new URL(url);
    const refused=refusal(main,page.title);
    if (nav.errorText||refused||!main||main.status<200||main.status>=400||D.sensitivePage(final.href)||siteOf(final.hostname)!==siteOf(start.hostname)||!final.hostname.includes(".")) return {status:"unavailable",http:main?.status||null,reason:refused?"refused":"navigation/redirect",loaded};
    for(let i=0;i<o.scrolls;i++){await evaluate(session,`scrollTo(0,Math.min(document.documentElement.scrollHeight,${i+1} * innerHeight));true`);await sleep(350);}
    await evaluate(session,"scrollTo(0,0);true"); await sleep(200);
    const snapshot=crypto.randomUUID();
    const pageRef=ref.forPage(final.href), frame=(await cdp("Page.getFrameTree",{},session)).frameTree.frame.id;
    const {executionContextId}=await cdp("Page.createIsolatedWorld",{frameId:frame,worldName:"egress-adlearn-lab"},session);
    const run=async expression=>{const r=await cdp("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true,contextId:executionContextId},session);if(r.exceptionDetails)throw new Error("ad feature probe failed");return r.result.value;};
    const capture=async suffix=>{try {const r=await cdp("Page.captureScreenshot",{format:"jpeg",quality:60,captureBeyondViewport:false},session);fs.writeFileSync(path.join(photoDir,`${sampleId}-${arm}-${suffix}.jpg`),Buffer.from(r.data,"base64"),{mode:0o600});}catch{/* Missing image never becomes a review. */}};
    await run(`${source}\n;(${installAdProbe.toString()})(${JSON.stringify({selectors:pageRef.selectors,adHosts:ref.hosts,failures:[...failures]})});true`);
    before=await run("__adLearnLab.scan()"); before.coverage.unsupported+=pageRef.programs.length;
    await capture("before");
    let ocr={attempted:0,hits:0,unavailable:0,ms:0};
    if(o.ocr){
      const assets=new Map();
      for(const r of before.rows.filter(r=>!M.hasDisclosure(r.f)&&r.smallAssets?.length).slice(0,12)){
        const b=r.smallAssets[0];if(b.x<0||b.y<0)continue;const name=`${snapshot}-${r.id}-asset.jpg`, file=path.join(photoDir,name);
        try{const image=await cdp("Page.captureScreenshot",{format:"jpeg",quality:85,captureBeyondViewport:true,clip:{x:b.x,y:b.y,width:b.w,height:b.h,scale:1}},session);if(image.data){fs.writeFileSync(file,Buffer.from(image.data,"base64"),{mode:0o600});assets.set(name,{file,r});}}catch{}
      }
      if(assets.size){
        ocr.attempted=assets.size;const start=performance.now();
        try{const results=JSON.parse(execFileSync(o.ocr,[...assets.values()].map(x=>x.file),{encoding:"utf8",timeout:15000,maxBuffer:100000}));for(const result of results){const item=assets.get(result.file);if(!item)continue;if(result.status!=="ok"){ocr.unavailable++;continue;}if(result.hit===true&&Number(result.confidence)>=0.80){item.r.f.disclosureAsset=true;item.r.ocr=true;ocr.hits++;}}}catch{ocr.unavailable=assets.size;}
        ocr.ms=Math.round(performance.now()-start);
      }
    }
    if(o.phase==="collect"){
      for(const r of before.rows.filter(r=>r.guard).slice(0,24)){
        const b=r.b; if(b.x<0||b.y<0||b.w<1||b.h<1)continue;
        try{const image=await cdp("Page.captureScreenshot",{format:"jpeg",quality:70,captureBeyondViewport:true,clip:{x:b.x,y:b.y,width:b.w,height:b.h,scale:1}},session);if(image.data)fs.writeFileSync(path.join(photoDir,`${snapshot}-${r.id}.jpg`),Buffer.from(image.data,"base64"),{mode:0o600});}catch{}
      }
    }
    if(o.phase==="trial"){
      controlsBefore=await run("__adLearnLab.controlSnapshot(true)");
      // On production-like Standard, these are still shadow predictions. A
      // trial only applies a small corroborated subset in this throwaway page.
      selected=before.rows.map(r=>({id:r.id,score:M.score(r.f,o.model),guard:r.guard,listMatch:r.listMatch,known:r.known,gap:r.gap})).filter(r=>r.score!==null&&r.score>=o.model.threshold);
      const eligible=selected.filter(r=>r.guard).map(r=>r.id);
      // Candidate crops for a HUMAN review, never programmatic visual labels.
      // Bounded to the small guarded set and retained locally only.
      for(const id of [...eligible,...selected.filter(r=>!r.guard).map(r=>r.id)].slice(0,24)){
        const b=before.rows.find(r=>r.id===id)?.b;
        if(!b||b.x<0||b.y<0||b.w<1||b.h<1)continue;
        try{const r=await cdp("Page.captureScreenshot",{format:"jpeg",quality:70,captureBeyondViewport:true,clip:{x:b.x,y:b.y,width:b.w,height:b.h,scale:1}},session); if(r.data)fs.writeFileSync(path.join(photoDir,`${snapshot}-${id}.jpg`),Buffer.from(r.data,"base64"),{mode:0o600});}catch{}
      }
      outcome=await run(`__adLearnLab.trial(${JSON.stringify(eligible)})`);
      await sleep(150); controlsAfter=await run("__adLearnLab.controlSnapshot()"); after=await run("__adLearnLab.scan()"); after.coverage.unsupported+=pageRef.programs.length;
      await capture("after"); restored=await run("__adLearnLab.undo()");
    }
    const day=localDay();
    const rows=before.rows.map(r=>({...r,id:`${snapshot}:${r.id}`,localId:r.id,group:siteOf(final.hostname),host:final.hostname,kind:"public",arm,day,snapshot,page:sha(final.origin+final.pathname).slice(0,24),referenceMeasured:loaded&&!r.shadow&&!before.coverage.truncated&&before.coverage.queryErrors===0&&before.rows.length>0,layoutVerified:outcome?.collapses?.some(c=>c.id===r.id&&c.verified)===true&&JSON.stringify(controlsBefore)===JSON.stringify(controlsAfter)&&restored?.visible===restored?.total&&restored?.total===outcome?.applied?.length,reviewImage:fs.existsSync(path.join(photoDir,`${snapshot}-${r.id}.jpg`))?`shots/${snapshot}-${r.id}.jpg`:null}));
    return {status:"ok",http:main.status,loaded,host:final.hostname,group:siteOf(final.hostname),snapshot,day,rows,metrics:before.metrics,coverage:before.coverage,ocr,trial:o.phase==="trial"?{selected,applied:outcome.applied,rejected:outcome.rejected,collapses:outcome.collapses,after:after.metrics,afterCoverage:after.coverage,controlsBefore,controlsAfter,restored}:null};
  } catch(error){ return {status:"unavailable",reason:String(error?.message||"browser error").slice(0,160)}; }
  finally {await browser.close();await removeProfile(profile);}
}
function writeDataset(out,record){const rows=record.pages.filter(p=>p.result?.status==="ok").flatMap(p=>p.result.rows);atomic(path.join(out,"dataset.jsonl"),rows.map(r=>JSON.stringify(r)).join("\n")+(rows.length?"\n":""));}
async function main(){
  const o=args(process.argv.slice(2));fs.mkdirSync(o.out,{recursive:true,mode:0o700});if(freeGB(o.out)<5)throw new Error("Disk below 5 GB");
  const shots=path.join(o.out,"shots");fs.mkdirSync(shots,{recursive:true,mode:0o700});
  const frozen=path.join(o.out,"easylist.txt"),state=path.join(o.out,"pages.json");
  if(!fs.existsSync(frozen)){
    const dir=path.join(process.env.EGRESS_GUARD_DATA||path.join(os.homedir(),"Library/Application Support/Egress Guard/data"),"browser-filters");
    const entry=readCachedFilter(dir,FILTER_LISTS.find(f=>f.id==="easylist"));atomic(frozen,entry.body);
  }
  const listHash=fileHash(frozen),buildHash=fileHash(path.join(o.extension,"rules/build.json")), modelHash=o.model?sha(JSON.stringify(o.model)):null;
  const settings={schema:1,sampleDate:sample.date,phase:o.phase,probeHash:sha(source+installAdProbe.toString()),listHash,buildHash,modelHash,ocrHash:o.ocr?fileHash(o.ocr):null,settle:o.settle,scrolls:o.scrolls};
  const record=fs.existsSync(state)?JSON.parse(fs.readFileSync(state,"utf8")):{settings,pages:[]};
  if(JSON.stringify(record.settings)!==JSON.stringify(settings))throw new Error("Resume must use the same sample, phase, list, build, model and settle settings");
  const ref=reference(fs.readFileSync(frozen,"utf8"));
  for(const i of o.sites){const item=sample.sites[i-1], u=new URL(item.url);if(u.protocol!=="https:"||u.username||u.password||u.search||D.sensitivePage(u.href))continue;
    for(const arm of o.phase==="collect"?["chrome","standard"]:["standard"]){
      if(record.pages.some(p=>p.index===i&&p.arm===arm))continue;if(freeGB(o.out)<5)throw new Error("Disk below 5 GB; stopped, previous rows retained");
      const result=await visit(o,u.href,arm,ref,shots,i);record.pages.push({index:i,category:item.category,arm,result});atomic(state,JSON.stringify(record,null,2)+"\n");writeDataset(o.out,record);
      console.log(`${i} ${u.hostname} ${arm}: ${result.status}${result.status==="ok"?` candidates=${result.metrics.candidateCount} reference=${result.metrics.visibleAds} gap-like=${result.metrics.gapLike}${result.trial?` trial=${result.trial.applied.length}/${result.trial.selected.length}`:""}`:` (${result.reason})`}`);
    }
  }
  console.log(`Saved ${record.pages.length} arm observations locally; review unknown/unsupported rows before promotion.`);
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main().catch(e=>{console.error(e.message);process.exitCode=1;});
