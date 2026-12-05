// Disposable managed build adapter. Never modifies the source package or the
// release builder. A generated test CRX key prevents sharing the live ID.
// The opt-in managed artifact replaces ONE synthetic DNR rule, retaining the
// existing rule bank, service worker, dynamic policy and header handling.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";
import {execFileSync} from "node:child_process";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const PRE = "pre.managed.test", LATE = "late.managed.test", BODY = "body.managed.test";
export const PRE_RULESET = "managed-lab-parity";
const idForKey = key => [...crypto.createHash("sha256").update(Buffer.from(key, "base64")).digest().subarray(0, 16)]
  .flatMap(b => [b >> 4, b & 15]).map(b => String.fromCharCode(97 + b)).join("");

export function fixtureConfig() {
  // Raw marker is synthetic and only retained in the lab server's memory.
  // No raw marker is written into extension files, policies or results.
  const marker = crypto.randomBytes(16).toString("hex");
  const fixtureKey = crypto.randomBytes(32);
  const leafPath = ["envelope", "lab_id"];
  const endpoint = `https://${BODY}/report`;
  const digest = crypto.createHmac("sha256", fixtureKey).update(JSON.stringify(["EG-WR-LAB-leaf-v1", endpoint, leafPath, marker])).digest("hex");
  const config = {fixtureKey: fixtureKey.toString("hex"), entries: [
    {kind:"pre",host:PRE,path:"/block.js",method:"GET",type:"script"},
    {kind:"admittedLate",host:LATE,path:"/known.js",method:"GET",type:"script"},
    {kind:"body",host:BODY,path:"/report",method:"POST",type:"xmlhttprequest",leafPath,digest},
  ]};
  fixtureKey.fill(0);
  return {marker, config};
}

export function testIdentity() {
  const pair = crypto.generateKeyPairSync("rsa", {modulusLength: 2048, publicExponent:0x10001});
  const key = pair.publicKey.export({type:"spki",format:"der"}).toString("base64");
  return {key, id:idForKey(key), privateKey:pair.privateKey};
}

function writeJSON(file, value) { fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n"); }
function regularTree(dir) {
  for(const entry of fs.readdirSync(dir,{withFileTypes:true})) {
    if(entry.isDirectory()) regularTree(path.join(dir,entry.name));
    else if(!entry.isFile()) throw Error("artifact must contain only regular files and directories");
  }
}
export function deriveVariant({baseline, out, managed, fixture, identity, updateUrl}) {
  baseline = fs.realpathSync(baseline);
  out = path.resolve(out);
  if (out === baseline || out.startsWith(baseline + path.sep) || fs.existsSync(out)) throw Error("variant needs a new disposable directory");
  if (typeof managed !== "boolean" || !fixture || !identity || !/^http:\/\/127\.0\.0\.1:\d+\/updates\.xml$/.test(updateUrl))
    throw Error("invalid isolated lab build arguments");
  const manifest = JSON.parse(fs.readFileSync(path.join(baseline, "manifest.json"), "utf8"));
  if (manifest.manifest_version !== 3 || manifest.permissions.includes("webRequestBlocking") ||
      manifest.background?.service_worker !== "background.js" || !manifest.key || !manifest.declarative_net_request?.rule_resources)
    throw Error("expected an ordinary MV3 Chrome artifact");
  regularTree(baseline);
  const originalId = idForKey(manifest.key);
  fs.cpSync(baseline, out, {recursive:true, errorOnExist:true, filter: source => path.basename(source) !== "_metadata"});
  manifest.name += managed ? " (managed fixture only)" : " (DNR fixture only)";
  manifest.key = identity.key;
  manifest.update_url = updateUrl;
  // Chrome needs the same ephemeral test ID in all redirects and own metadata.
  // No list matching/condition changes. Only origin substitutions, when present.
  const rules = manifest.declarative_net_request.rule_resources;
  for (const resource of rules) {
    const file = path.resolve(out, resource.path);
    if (!file.startsWith(out + path.sep)) throw Error("invalid baseline ruleset path");
    const source = fs.readFileSync(file,"utf8");
    const replaced = source.replaceAll(`chrome-extension://${originalId}/`, `chrome-extension://${identity.id}/`);
    if (source !== replaced) fs.writeFileSync(file,replaced);
  }
  if (rules.some(r => r.id === PRE_RULESET)) throw Error("baseline already contains fixture rules");
  if (!managed) {
    const file = "rules/managed-lab-parity.json";
    const pre = [{id:1, priority:17, action:{type:"block"}, condition:{
      regexFilter:"^https://pre\\.managed\\.test/block\\.js(?:\\?.*)?$", isUrlFilterCaseSensitive:true,
      requestMethods:["get"],resourceTypes:["script"],
    }}];
    writeJSON(path.join(out,file),pre);
    rules.push({id:PRE_RULESET,enabled:true,path:file});
  } else manifest.permissions = [...manifest.permissions,"webRequestBlocking"];
  // The real worker keeps running; only the explicitly flagged variant
  // registers the experimental listeners.
  const workerPath = path.join(out,"background.js");
  let worker = fs.readFileSync(workerPath,"utf8").replaceAll(originalId, identity.id);
  if (managed) {
    for (const name of ["webrequest-hmac.js","webrequest.js"]) worker += "\n" + fs.readFileSync(path.join(ROOT,"browser/core",name),"utf8") + "\n";
    worker += `\n;globalThis.__EGManagedLab = EGWebRequest.install(chrome, ${JSON.stringify(fixture.config)});\n`;
  }
  fs.writeFileSync(workerPath,worker);
  writeJSON(path.join(out,"manifest.json"),manifest);
  return {id:identity.id,version:manifest.version,managed,dir:out,baselineBuild:JSON.parse(fs.readFileSync(path.join(baseline,"rules/build.json"),"utf8")).build};
}

export function packVariant({chrome, variant, privateKey, scratch}) {
  // Official Chromium CRX packer. Private key exists only in the isolated
  // container, never in a mounted repository or the owner's profile.
  const key = path.join(scratch,"lab-signing.pem");
  if (!fs.existsSync(key)) fs.writeFileSync(key,privateKey.export({type:"pkcs8",format:"pem"}),{mode:0o600,flag:"wx"});
  const profile = fs.mkdtempSync(path.join(scratch,"pack-profile-"));
  try {
    execFileSync(chrome,["--headless","--no-sandbox","--disable-gpu","--no-first-run",`--user-data-dir=${profile}`,
      `--pack-extension=${variant.dir}`,`--pack-extension-key=${key}`],{stdio:"pipe",timeout:120000});
    const file=variant.dir+".crx";
    const header=Buffer.alloc(8),fd=fs.openSync(file,"r");
    try { fs.readSync(fd,header,0,header.length,0); } finally { fs.closeSync(fd); }
    if(header.toString("ascii",0,4)!=="Cr24" || header.readUInt32LE(4)!==3) throw Error("CRX3 packing failed");
    return file;
  } finally { fs.rmSync(profile,{recursive:true,force:true}); }
}
