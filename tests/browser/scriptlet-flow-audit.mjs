// Public-flow smoke gate: four primary arms plus matched parent Standard/Strict
// controls. Anonymous disposable profiles, no passwords, consent bypass, comments
// posted, purchase, payment or order submission. Inaccessible routes are UNKNOWN.
import fs from "node:fs";
import path from "node:path";
import {pathToFileURL} from "node:url";
import {DEFAULT_CHROME, sleep, waitFor, removeProfile} from "./cdp.mjs";

const opts = {};
for (let i = 2; i < process.argv.length; i += 2) {
  const key = process.argv[i].slice(2);
  if (!["harness-root","before","extension","ubol","out","chrome","only","arms"].includes(key) || !process.argv[i+1]) throw Error("Invalid option " + key);
  opts[key] = ["only","arms"].includes(key)?process.argv[i+1]:path.resolve(process.argv[i+1]);
}
for (const key of ["harness-root","before","extension","ubol","out"]) if (!opts[key]) throw Error("Required --" + key);
const {openAuditSession} = await import(pathToFileURL(path.join(opts["harness-root"],"lab/cosmetic/cdp.mjs")).href);
const manifest = JSON.parse(fs.readFileSync(path.join(opts.ubol,"manifest.json")));
if (manifest.manifest_version !== 3 || !manifest.declarative_net_request?.rule_resources?.length) throw Error("Expected pinned uBOL MV3");
let cases = [
  {id:"sign-in-yahoo",flow:"sign-in",url:"https://login.yahoo.com/"},
  {id:"sign-in-github",flow:"sign-in",url:"https://github.com/login"},
  {id:"checkout-walmart",flow:"checkout",cart:"https://www.walmart.com/cart",url:"https://www.walmart.com/ip/Mainstays-4-Slice-Toaster-Black-with-6-Shade-Settings-and-Removable-Crumb-Tray/3768919920"},
  {id:"checkout-amazon",flow:"checkout",cart:"https://www.amazon.com/gp/cart/view.html",url:"https://www.amazon.com/HABA-Game-Meets-Puzzle-Copter/dp/B00Q6IZBIQ/"},
  {id:"video-dailymotion",flow:"video",url:"https://www.dailymotion.com/video/xc0im5e"},
  {id:"video-youtube",flow:"video",url:"https://www.youtube.com/watch?v=kJQP7kiw5Fk"},
  {id:"comments-reddit",flow:"comments",url:"https://www.reddit.com/r/Muppets/comments/1s5m8s0/finally_found_the_tea_cup/"},
];
cases.push({id:"comments-youtube",flow:"comments",url:cases.find(c=>c.id==="video-youtube").url});
let arms = [
  ["chrome",null,null],["standard",opts.extension,"standard"],["strict",opts.extension,"strict"],["ubol-complete",opts.ubol,"peer"],
  ["parent-standard",opts.before,"standard"],["parent-strict",opts.before,"strict"],
];
if(opts.only){
  const wanted=opts.only.split(",");
  if(wanted.some(x=>!cases.some(c=>c.id===x)))throw Error("Unknown flow case");
  cases=cases.filter(c=>wanted.includes(c.id));
}
if(opts.arms){
  const wanted=opts.arms.split(",");
  if(wanted.some(x=>!arms.some(a=>a[0]===x)))throw Error("Unknown arm");
  arms=wanted.map(x=>arms.find(a=>a[0]===x));
}
const record = {cases, primary:arms.filter(a=>!a[0].startsWith("parent-")).map(a=>a[0]), parentControls:arms.filter(a=>a[0].startsWith("parent-")).map(a=>a[0]), results:{}, peer:null};
fs.mkdirSync(opts.out,{recursive:true,mode:0o700});
const save = () => fs.writeFileSync(path.join(opts.out,"flows.json"),JSON.stringify(record,null,2)+"\n",{mode:0o600});
async function setupPeer(browser, extension) {
  const {cdp,evaluate}=browser;
  const {id}=await cdp("Extensions.loadUnpacked",{path:extension});
  const {targetId}=await cdp("Target.createTarget",{url:`chrome-extension://${id}/dashboard.html`,background:true});
  const page=(await cdp("Target.attachToTarget",{targetId,flatten:true})).sessionId;
  try {
    const state=()=>evaluate(page,`(async()=>({mode:await chrome.runtime.sendMessage({what:"getDefaultFilteringMode"}),rulesets:await chrome.declarativeNetRequest.getEnabledRulesets(),scripts:(await chrome.scripting.getRegisteredContentScripts()).map(s=>s.id)}))()`);
    const count=manifest.declarative_net_request.rule_resources.filter(r=>r.enabled).length;
    if (!await waitFor(async()=>{try{const s=await state();return s.rulesets.length===count&&s.scripts.includes("css-specific");}catch{return false;}},90000)) throw Error("uBOL not ready");
    if ((await state()).mode!==3 && await evaluate(page,'chrome.runtime.sendMessage({what:"setDefaultFilteringMode",level:3})')!==3) throw Error("uBOL Complete refused");
    if (!await waitFor(async()=>{const s=await state();return s.mode===3&&s.scripts.includes("css-specific")&&s.scripts.some(x=>x.startsWith("scriptlets-main"))&&s.scripts.some(x=>x.startsWith("css-generic"));},60000)) throw Error("uBOL Complete readback failed");
    const s=await state();record.peer={mode:s.mode,rulesets:s.rulesets.length,scripts:s.scripts.length};save();
    return id;
  } finally {await cdp("Target.closeTarget",{targetId}).catch(()=>{});}
}
const visible = el => el && el.getBoundingClientRect().width>0 && el.getBoundingClientRect().height>0 &&
  getComputedStyle(el).visibility!=="hidden" && getComputedStyle(el).display!=="none";
async function clickControl(browser,page,pattern) {
  const p=await browser.evaluate(page,`(() => {
    const visible=${visible.toString()}, rx=new RegExp(${JSON.stringify(pattern)},"i");
    const el=[...document.querySelectorAll('button,a,[role=button],input[type=submit]')].find(x=>visible(x)&&!x.disabled&&x.getAttribute('aria-disabled')!=='true'&&rx.test((x.innerText||x.value||x.getAttribute('aria-label')||'').trim()));
    if(!el)return null;el.scrollIntoView({block:'center'});const r=el.getBoundingClientRect(),x=r.x+r.width/2,y=r.y+r.height/2;
    return el.contains(document.elementFromPoint(x,y))?{x,y}:null;
  })()`);
  if (!p) return false;
  await browser.cdp("Input.dispatchMouseEvent",{type:"mousePressed",...p,button:"left",clickCount:1},page);
  await browser.cdp("Input.dispatchMouseEvent",{type:"mouseReleased",...p,button:"left",clickCount:1},page);
  return true;
}
async function inspect(browser,page,flow) {
  const evaluate = s => browser.evaluate(page,s);
  const wall = await evaluate(`/access denied|verify (?:that )?you are human|unusual traffic|robot check|enable javascript to continue|captcha/i.test(document.title+" "+(document.body?.innerText||"").slice(0,2000))`);
  if(wall)return {ok:null,reason:"access/verification wall"};
  // Anonymous Amazon carts sometimes redirect to a server-side checkpoint.
  // It is not a cart UI failure and must never be clicked through by this audit.
  if(flow==="cart" && await evaluate('location.hostname==="www.amazon.com" && location.pathname==="/checkpoint/continue"'))
    return {ok:null,reason:"Amazon cart checkpoint (access wall)"};
  if(flow==="sign-in") {
    const control=await evaluate(`(() => {const visible=${visible.toString()};return [...document.querySelectorAll('input[type=email],input[type=password],input[autocomplete=username],input[name=username],input[name=login],input[type=tel]')].some(x=>visible(x)&&!x.disabled)})()`);
    return {ok:control,reason:control?"visible credential field (not filled)":"credential field unavailable"};
  }
  if(flow==="checkout") {
    const add=await clickControl(browser,page,"^add to cart$");
    if(!add)return {ok:null,reason:"no reachable add-to-cart control"};
    // Do not cancel an in-flight cart mutation by navigating immediately.
    // The explicit cart/checkout entry remains the positive witness.
    await sleep(6500);
    return {ok:null,added:true,reason:"anonymous cart action attempted; inspect cart next"};
  }
  if(flow==="cart") {
    const checkout=await clickControl(browser,page,"^(?:continue to |proceed to |go to |start )?checkout(?:\\s*\\(\\d+ items?\\))?$");
    if(!checkout)return {ok:false,reason:"no reachable checkout control after add to cart"};
    await sleep(1500);
    const next=await waitFor(()=>evaluate(`(() => {const visible=${visible.toString()};return /checkout|signin|login|sign-in|account/.test(location.pathname.toLowerCase())||[...document.querySelectorAll('input,button')].some(x=>visible(x)&&/^(?:sign in|continue as guest|guest checkout)$/i.test((x.innerText||x.value||x.getAttribute('aria-label')||'').trim()))})()`),8000);
    return {ok:next,reason:next?"checkout or sign-in step reached; stopped before credentials/payment":"checkout step not confirmed"};
  }
  if(flow==="video") {
    const probe=()=>evaluate(`(() => {const visible=${visible.toString()},v=[...document.querySelectorAll('video')].find(visible);return v?{time:v.currentTime,paused:v.paused,ready:v.readyState,ended:v.ended,ad:Boolean(document.querySelector('#movie_player.ad-showing'))}:null})()`);
    let a=await probe();
    if(!a||a.paused){await clickControl(browser,page,"^(?:play|play video)$");await sleep(1100);a=await probe();}
    if(!a)return {ok:null,reason:"top-level video not observable"};
    if(a.ad){await waitFor(async()=>!(await probe())?.ad,8000);a=await probe();}
    if(!a||a.ad)return {ok:null,reason:"content playback not observable during pre-roll"};
    await sleep(2500);
    const b=await probe(),ok=Boolean(b&&!b.ad&&b.time>a.time+0.25);
    return {ok,reason:ok?"visible video time advanced":"video time did not advance"};
  }
  if(flow==="comments") {
    await evaluate("document.querySelector('#comments')?.scrollIntoView({block:'start'})");
    let count=0;
    await waitFor(async()=>{count=await evaluate(`(() => {const visible=${visible.toString()};return [...document.querySelectorAll('shreddit-comment,[data-testid=comment],ytd-comment-thread-renderer,.Comment')].filter(visible).length})()`);return count>0;},8000);
    return {ok:count>0,reason:count?"rendered comments":"no visible comment elements",count};
  }
}
try {
  for (const [arm,extension,level] of arms) {
    const disk=fs.statfsSync(opts.out);if(disk.bavail*disk.bsize<5*1024**3)throw Error("Under 5 GiB free");
    const profile=fs.mkdtempSync(path.join(opts.out,"profile-"));
    let session;
    try {
      session=await openAuditSession({chrome:opts.chrome||DEFAULT_CHROME,profile,extension,level:level==="peer"?"standard":level,settleMs:3500,timeout:45000,...(level==="peer"?{setup:setupPeer}:{})});
      for(const c of cases) {
        let result=await session.visit(c.url,(b,p)=>inspect(b,p,c.flow));
        if(c.flow==="checkout"&&result.audit?.added) result=await session.visit(c.cart,(b,p)=>inspect(b,p,"cart"));
        const row=record.results[c.id]||={};
        row[arm]={status:result.status??null,refused:result.refused??null,error:result.auditError??null,...(result.audit||{ok:null})};
        console.log(c.id,arm,JSON.stringify(row[arm]));save();
      }
    } catch(e) {record.results[arm+"-error"]=String(e.message||e).slice(0,160);save();}
    finally {await session?.close().catch(()=>{});await removeProfile(profile);}
  }
} finally {
  record.summary=Object.fromEntries(cases.map(c=>{
    const r=record.results[c.id]||{}, pairs=[["parent-standard","standard"],["parent-strict","strict"]];
    const worse=pairs.some(([before,after])=>r[before]?.ok===true&&r[after]?.ok!==true &&
      !(c.id==="checkout-amazon" && r[after]?.reason==="Amazon cart checkpoint (access wall)"));
    const complete=arms.every(([arm])=>r[arm]?.ok===true);
    return [c.id,worse?"FAIL":complete?"PASS":"UNKNOWN"];
  }));
  record.flowSummary=Object.fromEntries([...new Set(cases.map(c=>c.flow))].map(flow=>{
    const outcomes=cases.filter(c=>c.flow===flow).map(c=>record.summary[c.id]);
    return [flow,outcomes.includes("FAIL")?"FAIL":outcomes.includes("PASS")?"PASS":"UNKNOWN"];
  }));
  save();console.log(JSON.stringify({cases:record.summary,flows:record.flowSummary}));
}
if(Object.values(record.flowSummary).some(v=>v!=="PASS"))process.exitCode=1;
