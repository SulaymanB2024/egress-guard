// Opt-in receiver and card study. Run only via run-container.sh in a
// networkless disposable Linux container; no enrollment or host policies.
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {execFileSync} from "node:child_process";
import {startServer,send} from "../lib/server.mjs";
import {handleSite,handleFallback} from "../lib/site.mjs";
import {createSuite} from "../suite/engine.mjs";
import {TESTS} from "../suite/tests.mjs";
import {fixtureConfig,testIdentity,deriveVariant,packVariant} from "./artifact.mjs";
import {openArm,runCard} from "./browser.mjs";
import {extraFixtures,checkFixture} from "./fixtures.mjs";
import {pairedCost} from "./gate.mjs";

const POLICY_DIR="/etc/chromium/policies/managed", POLICY=path.join(POLICY_DIR,"egress-guard-fixture-only.json");
const chrome="/usr/bin/chromium";
function options(argv) {
  const out={enabled:false,baseline:null,card:false,cost:false,rounds:200};
  for(let i=0;i<argv.length;i++){
    const a=argv[i];
    if(a==="--managed-webrequest-lab")out.enabled=true;
    else if(a==="--baseline")out.baseline=argv[++i];
    else if(a==="--card")out.card=true;
    else if(a==="--cost-study")out.cost=true;
    else if(a==="--rounds")out.rounds=Number(argv[++i]);
    else throw Error("unknown lab argument");
  }
  if(!out.enabled || out.baseline!=="/input/chrome" || !Number.isSafeInteger(out.rounds) || out.rounds<30 || out.rounds>500)
    throw Error("explicit managed lab flag and read-only isolated baseline required");
  return out;
}
function isolated() {
  if(process.platform!=="linux"||!fs.existsSync("/.dockerenv")||process.env.EG_WR_DISPOSABLE!=="1"||process.getuid()!==0||
     Object.values(os.networkInterfaces()).flat().some(x=>x&&!x.internal)) throw Error("run only in an isolated networkless Docker container");
  if(!fs.existsSync(POLICY_DIR)||fs.readdirSync(POLICY_DIR).length) throw Error("fresh empty disposable policy directory required");
  const disk=fs.statfsSync("/tmp");
  if(disk.bavail*disk.bsize<5e9)throw Error("less than 5 GB available in lab container");
}
function cardComparison(a,b) {
  const prev=new Map(a.map(row=>[row.id,row]));
  const changes=b.filter(row=>!prev.has(row.id)||prev.get(row.id).tracked!==row.tracked);
  return {complete:a.length===35&&b.length===35&&a.every(c=>c.qualified)&&b.every(c=>c.qualified),
    unchanged:changes.length===0,changes:changes.map(row=>({id:row.id,before:prev.get(row.id)?.tracked??null,after:row.tracked}))};
}
async function main() {
  const opt=options(process.argv.slice(2));isolated();
  const packageManifest=JSON.parse(fs.readFileSync(path.join(opt.baseline,"manifest.json"),"utf8"));
  const browserMajor=Number((execFileSync(chrome,["--version"],{encoding:"utf8",timeout:15000}).match(/\b(\d+)\./)||[])[1]);
  if(!Number.isInteger(browserMajor) || browserMajor<Number(String(packageManifest.minimum_chrome_version||"0").split(".")[0]))
    throw Error("isolated Chromium is below the baseline's minimum version");
  const scratch=fs.mkdtempSync("/tmp/eg-managed-");
  const identity=testIdentity(),fixture=fixtureConfig(),extra=extraFixtures(fixture.marker),suite=createSuite(TESTS);
  if(suite.cases.length!==35)throw Error("card size changed; update exact comparator with measure owner");
  const rows={},arms=new Set();
  let server=null,active=null,policyWritten=false,phase="server",result={scope:"synthetic policy-installed Chromium",cardCases:suite.cases.length,arms:rows};
  try {
    const crx={};
    server=await startServer({certDir:path.join(scratch,"cert"),handle:(req,res,url)=>{
      // Local, root-owned throwaway updater, not a public CRX host.
      if(url.hostname==="127.0.0.1"){
        if(url.pathname==="/updates.xml"&&active) {
          const xml=`<?xml version="1.0" encoding="UTF-8"?><gupdate xmlns="http://www.google.com/update2/response" protocol="2.0"><app appid="${identity.id}"><updatecheck codebase="http://127.0.0.1:${server.port}/fixture.crx" version="${active.version}"/></app></gupdate>`;
          return send(res,200,"text/xml",xml);
        }
        if(url.pathname==="/fixture.crx"&&active&&crx[active.managed?"managed":"dnr"]){
          const file=crx[active.managed?"managed":"dnr"];
          res.writeHead(200,{"content-type":"application/x-chrome-extension","content-length":fs.statSync(file).size,"cache-control":"no-store"});
          return fs.createReadStream(file).pipe(res);
        }
        return send(res,404,"text/plain","local fixture only");
      }
      return extra.handle(req,res,url)||suite.handle(req,res,url)||handleSite(req,res,url)||handleFallback(req,res,url);
    }});
    phase="package";
    const vars={};
    const updateUrl=`http://127.0.0.1:${server.port}/updates.xml`;
    for (const [name,managed] of [["dnr",false],["managed",true]]) {
      const variant=deriveVariant({baseline:opt.baseline,out:path.join(scratch,name),managed,fixture,identity,updateUrl});
      crx[name]=packVariant({chrome,variant,privateKey:identity.privateKey,scratch});
      vars[name]=variant;
    }
    result.baselineBuild=vars.dnr.baselineBuild;
    const armFor=async(name,variant)=>{
      phase="open "+name;
      active=variant;
      const arm=await openArm({chrome,profile:path.join(scratch,"profile-"+name),server,variant});
      arms.add(arm);
      return arm;
    };
    async function close(arm){await arm.close();arms.delete(arm);}
    async function testArm(name,arm,{extraFixture=true,card=opt.card}={}) {
      phase="exercise "+name;
      const row={version:arm.version,install:arm.install};
      if(extraFixture) {
        const before=await arm.counts();
        const state=await arm.visit(extra.begin(crypto.randomBytes(6).toString("hex")));
        if(state.timeout||state.unqualified||state.inflight||state.blocked)throw Error("extra fixture incomplete");
        row.extra=extra.finish(state.state);
        row.extra.pass=checkFixture(name,row.extra);
        if(name==="managed") {
          const counts=await arm.counts();
          row.extra.decisions=Object.fromEntries(Object.keys(counts).map(k=>[k,counts[k]-before[k]]));
          // Receiver truth and a live blocking event must agree, not just
          // permissions.contains() or manifest text.
          row.extra.pass&&=row.extra.decisions.pre===1&&row.extra.decisions.admittedLate===1&&row.extra.decisions.body===1;
        }
      }
      if(card)row.card=await runCard(arm,suite);
      rows[name]=row;
      console.log(JSON.stringify({completed:name,version:row.version,admin:row.install?.installType||null,
        fixturePass:row.extra?.pass??null,cardCount:row.card?.length??null}));
    }
    // Plain receiver/control arm first, before any policy file exists.
    let plain=await armFor("chrome",null);
    await testArm("chrome",plain);await close(plain);
    fs.writeFileSync(POLICY,JSON.stringify({ExtensionInstallForcelist:[`${identity.id};${updateUrl}`]}),{flag:"wx",mode:0o644});
    policyWritten=true;
    // Both installed using the same local policy, signing ID and version.
    // A fresh profile receives the selected package; same version prevents
    // the existing arm's periodic update from crossing arms.
    let dnr=await armFor("dnr",vars.dnr);await testArm("dnr",dnr);
    if(!opt.cost)await close(dnr);
    let managed=await armFor("managed",vars.managed);await testArm("managed",managed);
    if(opt.cost) {
      phase="paired cost";
      result.cost=await pairedCost(dnr,managed,{clean:"https://site-a.test/lab/load-clean",trackers:"https://site-a.test/lab/load"},
        {rounds:opt.rounds,startQuietMonitor:process.env.EG_WR_HOST_MONITOR==="1"});
      await close(dnr);
    }
    await close(managed);
    if(opt.card) {
      for(const [name,variant] of [["strict-dnr",vars.dnr],["strict-managed",vars.managed]]) {
        const arm=await armFor(name,variant);await arm.setStrict();
        await testArm(name,arm,{extraFixture:false});await close(arm);
      }
      result.card={standard:cardComparison(rows.dnr.card,rows.managed.card),
        strict:cardComparison(rows["strict-dnr"].card,rows["strict-managed"].card),plainComplete:rows.chrome.card.every(c=>c.qualified)};
    }
    result.functional=["chrome","dnr","managed"].every(name=>rows[name].extra.pass) &&
      (!opt.card||(result.card.plainComplete&&Object.values(result.card).filter(x=>typeof x==="object").every(x=>x.complete&&x.unchanged)));
    if(!result.functional || (opt.cost&&!result.cost.pass)) process.exitCode=1;
    console.log(JSON.stringify(result,null,2));
  } catch(error) {
    // The fixture never needs raw material in an error report. Redact even
    // the synthetic marker and key from diagnostic messages.
    const safe=String(error?.message||"unknown").replaceAll(fixture.marker,"[fixture]").replaceAll(fixture.config.fixtureKey,"[key]");
    result.error={phase,message:safe.slice(0,200)};
    result.functional=false;console.error(JSON.stringify(result,null,2));process.exitCode=1;
  } finally {
    for(const arm of arms)await arm.close().catch(()=>{});
    if(policyWritten)fs.unlinkSync(POLICY);
    if(server)await server.close();
    fs.rmSync(scratch,{recursive:true,force:true});
  }
}
await main().catch(error=>{console.error(String(error?.message||"lab failed").slice(0,200));process.exitCode=1;});
