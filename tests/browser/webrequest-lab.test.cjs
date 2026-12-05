const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const os=require("node:os");
const crypto=require("node:crypto");
const root=path.resolve(__dirname,"../..");
const temp=()=>fs.mkdtempSync(path.join(root,".cache","wr-test-"));
const artifactApi=()=>import("../../lab/managed/artifact.mjs");

test("explicit opt-in managed artifact retains normal rule bank and never puts marker into artifact",async()=>{
  const {deriveVariant,fixtureConfig,testIdentity,PRE_RULESET}=await artifactApi();
  fs.mkdirSync(path.join(root,".cache"),{recursive:true});
  const dir=temp();
  try {
    const original=path.join(dir,"base"),file=path.join(original,"rules","keep.json");
    fs.mkdirSync(path.dirname(file),{recursive:true});
    const normal=testIdentity(),lab=testIdentity(),fixture=fixtureConfig();
    const originalRules=JSON.stringify([{id:1,priority:1,action:{type:"block"},condition:{requestDomains:["control.test"]}}]);
    const manifest={manifest_version:3,name:"Example",version:"1.0.0",permissions:["webRequest","declarativeNetRequest"],key:normal.key,
      background:{service_worker:"background.js"},declarative_net_request:{rule_resources:[{id:"keep",path:"rules/keep.json",enabled:true}]}};
    fs.writeFileSync(path.join(original,"manifest.json"),JSON.stringify(manifest));
    fs.writeFileSync(path.join(original,"background.js"),`const own="${normal.id}";\n`);
    fs.writeFileSync(file,originalRules);
    fs.writeFileSync(path.join(original,"rules","build.json"),JSON.stringify({build:"fixture-base"}));
    const updateUrl="http://127.0.0.1:4321/updates.xml";
    for(const managed of [false,true]){
      const out=path.join(dir,managed?"managed":"dnr");
      const variant=deriveVariant({baseline:original,out,managed,fixture,identity:lab,updateUrl});
      const m=JSON.parse(fs.readFileSync(path.join(out,"manifest.json"),"utf8"));
      const worker=fs.readFileSync(path.join(out,"background.js"),"utf8");
      assert.equal(variant.id,lab.id);assert.equal(variant.baselineBuild,"fixture-base");
      assert.equal(m.permissions.includes("webRequestBlocking"),managed);
      assert.equal(m.declarative_net_request.rule_resources.some(r=>r.id===PRE_RULESET),!managed);
      assert.equal(fs.readFileSync(path.join(out,"rules","keep.json"),"utf8"),originalRules);
      assert.equal(worker.includes("__EGManagedLab"),managed);
      assert.ok(!worker.includes(fixture.marker));assert.ok(!worker.includes(normal.id));
      assert.ok(worker.includes(lab.id));
    }
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(original,"manifest.json"),"utf8")),manifest);
    assert.equal(fs.readFileSync(file,"utf8"),originalRules);
    assert.throws(()=>deriveVariant({baseline:original,out:original,managed:true,fixture,identity:lab,updateUrl}),/new disposable/);
    assert.throws(()=>deriveVariant({baseline:original,out:path.join(dir,"public"),managed:true,fixture,identity:lab,updateUrl:"https://example.com/updates.xml"}),/isolated/);
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
});

test("fixture gate requires true receiver absence, actual executed controls and matching POST controls",async()=>{
  const {checkFixture}=await import("../../lab/managed/fixtures.mjs");
  const contacts={pre:0,preControl:1,lateKnown:0,lateUnknown:1,lateControl:1,bodyKnown:0,bodyUnknown:1,bodyWrongLeaf:1,bodyOtherPath:1};
  const result={contacts,receipts:{...contacts},scripts:["lateControl","preControl"],posts:{bodyKnown:false,bodyUnknown:true,bodyWrongLeaf:true,bodyOtherPath:true}};
  assert.equal(checkFixture("managed",result),true);
  // Even if redaction kept the identifier out, a late contact is not closure.
  assert.equal(checkFixture("managed",{...result,contacts:{...contacts,lateKnown:1}}),false);
  assert.equal(checkFixture("managed",{...result,posts:{...result.posts,bodyOtherPath:false}}),false);
});

test("paired cost gate rejects imprecision and incomplete pairs even when interval includes zero",async()=>{
  const {resultForPairs}=await import("../../lab/managed/gate.mjs");
  const constant=Array.from({length:60},()=>[20,23]);
  assert.equal(resultForPairs(constant).pass,true);
  assert.equal(resultForPairs(constant.map(()=>[20,23.01])).pass,false);
  const wide=Array.from({length:60},(_,i)=>[40,i%2?50:30]);
  const failed=resultForPairs(wide);
  assert.ok(failed.delta.low<0&&failed.delta.high>0);
  assert.equal(failed.converged,false);assert.equal(failed.pass,false);
  assert.equal(resultForPairs(constant.slice(0,29)).pass,false);
  assert.equal(resultForPairs([...constant,[20,null]]).pass,false);
});
