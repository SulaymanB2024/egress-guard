// Four-arm ad/breakage audit using ads2's exact frozen URLs, reference list,
// viewport scanner, screenshot and native browser adapter. No alternate
// visible-ad classifier, network bypass, or modification to the peer build.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {pathToFileURL} from "node:url";
import {createRequire} from "node:module";
const require = createRequire(import.meta.url);
const hosts = require("../../browser/core/hosts.js");
const ARMS = ["chrome", "standard-before", "standard-after", "ubol-complete"];
const hash = data => crypto.createHash("sha256").update(data).digest("hex");
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));
const opts = {};
for (let i = 2; i < process.argv.length; i++) {
  const key = process.argv[i].slice(2);
  if (["preflight", "hostile", "retry"].includes(key)) { opts[key] = true; continue; }
  if (!["harness-root", "seed", "before", "extension", "ubol", "out", "only-sites", "screens", "settle", "chrome"].includes(key) || !process.argv[i+1]) throw Error("Unknown or missing option: " + key);
  opts[key] = process.argv[++i];
}
for (const k of ["harness-root","seed","before","extension","ubol","out"]) {
  if (!opts[k]) throw Error("Required --" + k);
  opts[k] = path.resolve(opts[k]);
}
const moduleOf = rel => import(pathToFileURL(path.join(opts["harness-root"], rel)).href);
const {inspectPage} = await moduleOf("lab/cosmetic-audit.mjs");
const {openAuditSession, removeProfile, waitFor, DEFAULT_CHROME} = await moduleOf("lab/cosmetic/cdp.mjs");
const {reference} = await moduleOf("lab/cosmetic/reference.mjs");
const {lossFlags} = await moduleOf("lab/cosmetic/metrics.mjs");
if (typeof inspectPage !== "function" || typeof openAuditSession !== "function") throw Error("Need ads2 shared-interface commit 68c7b3b or later");
const seed = read(path.join(opts.seed,"audit.json"));
if (seed.sites.length !== 60) throw Error("Need the complete frozen 60-site URL seed");
const easylist = fs.readFileSync(path.join(opts.seed,"easylist.txt"),"utf8");
const ref = reference(easylist);
const screens = Number(opts.screens || 8), settle = Number(opts.settle || 6500);
if (!Number.isInteger(screens) || screens < 2 || screens > 12 || !Number.isInteger(settle) || settle < 1000 || settle > 15000) throw Error("Unsafe/unmatched sample bounds");
const hostile = [43,51,52,36,54,53,1,2,3,4,5,6,10,11,49,50,55,31,57];
const order = opts["only-sites"] ? opts["only-sites"].split(",").map(Number) :
  opts.hostile ? hostile : [...new Set([...hostile,...Array.from({length:60},(_,i)=>i+1)])];
if (order.some(i=>!Number.isInteger(i)||i<1||i>60)) throw Error("Invalid frozen site number");
const publicUrl = value => {
  if (!value) return null;
  const u = new URL(value);
  if (u.protocol !== "https:" || u.username || u.password) throw Error("Audit URLs must be public HTTPS");
  return u.href;
};
const pages = order.flatMap(i=> {
  const s=seed.sites[i-1];
  return ["home","detail"].flatMap(type=> !s[type]?.url || opts.hostile && type==="detail" ? [] :
    [{id:`${i}-${type}`,site:hosts.siteOf(new URL(s.home.url).hostname),type,url:publicUrl(s[type].url)}]);
});
if (opts.hostile) pages.unshift({id:"google-search",site:"google.com",type:"search",url:"https://www.google.com/search?q=car+insurance+quote"});
const artifact = dir => read(path.join(dir,"rules/build.json")).build;
const peerManifest = read(path.join(opts.ubol,"manifest.json"));
const peerIdentity = {version:peerManifest.version, manifestSha256:hash(fs.readFileSync(path.join(opts.ubol,"manifest.json"))),
  mode:"Complete", path:opts.ubol};
if (peerManifest.manifest_version !== 3 || !peerManifest.declarative_net_request?.rule_resources?.length) throw Error("Expected pinned unpacked uBOL MV3");
const harnessFiles = ["lab/cosmetic-audit.mjs","lab/cosmetic/cdp.mjs","lab/cosmetic/reference.mjs","lab/cosmetic/dom.mjs","lab/cosmetic/metrics.mjs"];
const identity = {schema:1, seedSha256:hash(fs.readFileSync(path.join(opts.seed,"audit.json"))), easylistSha256:hash(easylist),
  harness: hash(harnessFiles.map(f=>hash(fs.readFileSync(path.join(opts["harness-root"],f)))).join("")),
  before:artifact(opts.before), after:artifact(opts.extension), peer:peerIdentity, screens,settle,hostile:Boolean(opts.hostile),pages};
if (opts.preflight) {
  console.log(JSON.stringify({pages:pages.length,sites:new Set(pages.map(p=>p.site)).size,before:identity.before,after:identity.after,peer:peerIdentity.version,screens,settle}));
  process.exit(0);
}
if (fs.statfsSync(path.dirname(opts.out)).bavail*fs.statfsSync(path.dirname(opts.out)).bsize < 5*1024**3) throw Error("Need 5 GiB free for the audit");
fs.mkdirSync(opts.out,{recursive:true,mode:0o700});
const file=path.join(opts.out,"audit.json"), shots=path.join(opts.out,"shots"), profiles=path.join(opts.out,"profiles");
fs.mkdirSync(shots,{recursive:true,mode:0o700});fs.mkdirSync(profiles,{recursive:true,mode:0o700});
const record=fs.existsSync(file)?read(file):{identity,created:new Date().toISOString(),results:{},peerReadback:null};
if (JSON.stringify(record.identity)!==JSON.stringify(identity)) throw Error("Resume must use identical source, URLs, artifacts, harness and sample method");
if (opts.retry) delete record.stopped;
const sessions=new Map();
let stop=false;
for(const sig of ["SIGINT","SIGTERM"])process.once(sig,()=>{stop=true;});
function save() {
  const tmp=file+".tmp"; fs.writeFileSync(tmp,JSON.stringify(record,null,2)+"\n",{mode:0o600});fs.renameSync(tmp,file);
}
async function setupPeer(browser, extension) {
  const {cdp,evaluate}=browser;
  const {id}=await cdp("Extensions.loadUnpacked",{path:extension});
  const {targetId}=await cdp("Target.createTarget",{url:`chrome-extension://${id}/dashboard.html`,background:true});
  const page=(await cdp("Target.attachToTarget",{targetId,flatten:true})).sessionId;
  try {
    const state=()=>evaluate(page,`(async()=>({mode:await chrome.runtime.sendMessage({what:"getDefaultFilteringMode"}),rulesets:await chrome.declarativeNetRequest.getEnabledRulesets(),scripts:(await chrome.scripting.getRegisteredContentScripts()).map(s=>s.id),regex:(await chrome.declarativeNetRequest.getDynamicRules()).filter(r=>r.condition.regexFilter).length}))()`);
    if(!await waitFor(async()=>{try{const s=await state();return s.rulesets.length===peerManifest.declarative_net_request.rule_resources.filter(r=>r.enabled).length && s.scripts.includes("css-specific");}catch{return false;}},90000))throw Error("uBOL did not become ready");
    if((await state()).mode!==3 && await evaluate(page,'chrome.runtime.sendMessage({what:"setDefaultFilteringMode",level:3})')!==3)throw Error("uBOL refused Complete");
    if(!await waitFor(async()=>{const s=await state();return s.mode===3&&s.scripts.includes("css-specific")&&s.scripts.some(x=>x.startsWith("scriptlets-main"))&&s.scripts.some(x=>x.startsWith("css-generic"));},60000))throw Error("uBOL Complete registration readback failed");
    const confirmed=await state();
    record.peerReadback={mode:confirmed.mode,enabledRulesets:confirmed.rulesets.length,registeredScripts:confirmed.scripts.length,dynamicRegex:confirmed.regex};
    save();
    return id;
  }finally{await cdp("Target.closeTarget",{targetId}).catch(()=>{});}
}
async function close(arm) {
  const h=sessions.get(arm);if(!h)return;
  sessions.delete(arm);
  try{if(h.session)await h.session.close();}finally{await removeProfile(h.profile);}
}
async function session(arm) {
  let h=sessions.get(arm);
  if(h&&!h.session?.reusable()){await close(arm);h=null;}
  if(!h){
    h={profile:fs.mkdtempSync(path.join(profiles,arm+"-"))};sessions.set(arm,h);
    const extension=arm==="chrome"?null:arm==="standard-before"?opts.before:arm==="standard-after"?opts.extension:opts.ubol;
    h.session=await openAuditSession({chrome:opts.chrome||DEFAULT_CHROME,profile:h.profile,extension,level:arm==="chrome"?null:"standard",settleMs:settle,
      ...(arm==="ubol-complete"?{setup:setupPeer}:{})});
  }
  return h.session;
}
const unusable=c=>!c||c.error||c.refused||c.auditError||c.visualIssue||!c.audit?.sampleComplete||c.audit.nodeLimit||c.audit.proceduralOverflow;
const transport=c=>/ERR_(?:CONNECTION|NAME_NOT_RESOLVED|INTERNET_DISCONNECTED|PROXY)/.test(c?.refused||c?.error||"");
function classify(c) {
  const a=c.audit,t=a?.settledTop;
  if(!c.refused&&t?.challenge)c.refused="Visible bot-verification prompt";
  if(t?.obstruction||a?.top?.obstruction)c.visualIssue=t?.obstruction||a.top.obstruction;
  if(c.sameRoute===false)c.visualIssue||="Public URL redirected to another route";
  if(t?.centerFrame?.covers&&(t.centerFrame.failed||t.composedText<200))c.visualIssue="Opaque or failed frame covers the viewport";
  if(t&&t.composedText===0&&!t.nav&&!t.headings&&!t.articles)c.visualIssue||="No rendered page content";
  return c;
}
function summarize() {
  const totals=Object.fromEntries(ARMS.map(a=>[a,{ads:0,gaps:0,overlays:0,rendered:0,obstructed:0,antiAdblockWalls:0}]));
  let compared=0, attempted=0, candidateLoss=0,peerLoss=0;
  for(const row of Object.values(record.results)){
    const c=row.configs;
    if(!ARMS.every(a=>c[a]))continue;
    attempted++;
    for(const a of ARMS){
      if(c[a].audit) totals[a].rendered++;
      const obstruction=c[a].audit?.settledTop?.obstruction||c[a].audit?.top?.obstruction;
      if(obstruction) totals[a].obstructed++;
      if(obstruction==="Anti-adblock prompt")totals[a].antiAdblockWalls++;
    }
    const egReady=a=>c[a]?.audit?.settledPolicy?.observed&&c[a].audit.settledPolicy.ready&&!c[a].audit.settledPolicy.pending;
    if(ARMS.some(a=>unusable(c[a]))||!egReady("standard-before")||!egReady("standard-after")||!record.peerReadback)continue;
    compared++;
    for(const a of ARMS){totals[a].ads+=c[a].audit.ad;totals[a].gaps+=c[a].audit.placeholder;totals[a].overlays+=c[a].audit.overlay;}
    row.candidateLoss=lossFlags(c);row.peerLoss=lossFlags({...c,"standard-after":c["ubol-complete"]});
    if(row.candidateLoss.length)candidateLoss++;if(row.peerLoss.length)peerLoss++;
  }
  if(!compared)for(const a of ARMS)for(const key of ["ads","gaps","overlays"])totals[a][key]=null;
  return {scheduled:pages.length,attempted,comparable:compared,noncomparable:attempted-compared,
    candidateLoss:compared?candidateLoss:null,peerLoss:compared?peerLoss:null,totals};
}
let consecutive=0;
try{
  for(const [i,p] of pages.entries()){
    if(stop)break;
    const disk=fs.statfsSync(opts.out);if(disk.bavail*disk.bsize<5*1024**3)throw Error("Under 5 GiB free");
    const row=record.results[p.id]||={page:p,configs:{}};
    const arms=i%2?[...ARMS].reverse():ARMS;
    for(const arm of arms){
      if(stop)break;
      if(row.configs[arm]&&!(opts.retry&&unusable(row.configs[arm])))continue;
      try {
        const s=await session(arm);
        const base=path.join(shots,p.id+"-"+arm);
        row.configs[arm]=classify(await s.visit(p.url,(browser,page,failed,contexts)=>
          inspectPage(browser,page,failed,ref,base,null,contexts,arm.startsWith("standard-"),null,screens),settle));
      }catch(error){row.configs[arm]={error:String(error.message||error).slice(0,200)};await close(arm).catch(()=>{});}
      save();
      const c=row.configs[arm];console.log(`${p.id} ${arm}: ${c.error||c.refused||c.auditError||c.visualIssue||`${c.audit.ad} ads, ${c.audit.placeholder} gaps, ${c.audit.overlay} overlays`}`);
    }
    consecutive=ARMS.every(a=>transport(row.configs[a]))?consecutive+1:0;
    if(consecutive>=2){record.stopped="Two all-arm public transport failures";break;}
  }
}finally{
  for(const arm of [...sessions.keys()])await close(arm).catch(()=>{});
  record.summary=summarize();save();console.log(JSON.stringify(record.summary));
}
if(stop||record.stopped||record.summary.attempted<pages.length)process.exitCode=1;
