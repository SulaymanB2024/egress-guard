// Opt-in real Chrome qualification, entirely loopback with synthetic values.
// node tests/browser/native/idcrawl-headless.mjs (reserve the shared browser slot)
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import {crawl} from "../../../learn/idcrawl/crawl.mjs";
import {DEFAULT_CHROME} from "../support/cdp.mjs";

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "eg-idcrawl-test-"));
const received = [], choices = [];
let home = 0, challenges = 0;
const fixture = `<!doctype html><title>Public fixture</title><p>Ordinary editorial content.</p>
<div id="cookie-banner" class="cookie-consent-banner" role="dialog" aria-label="Cookie consent" style="position:fixed;bottom:0;left:0;right:0;padding:16px;background:#fff;border-top:1px solid #000;z-index:9999">
<p>We use cookies to improve your experience and for analytics and advertising. You can accept or reject them.</p>
<button id="accept" onclick="fetch('/choice?result=accept');document.getElementById('cookie-banner').remove()">Accept all cookies</button>
<button id="reject" onclick="fetch('/choice?result=reject');document.getElementById('cookie-banner').remove()">Reject all</button></div>
<script>
const id = localStorage.getItem('fixture-id') || crypto.randomUUID(); localStorage.setItem('fixture-id', id);
document.cookie = 'fixture_id='+id+'; Path=/; Max-Age=3600; SameSite=Lax';
fetch('/collect/private-fixture-route?client='+id,{headers:{'X-Visitor':id},cache:'no-store'});
fetch('/events',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({nested:{client:id}})});
fetch('/data',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'form_id='+id});
</script>`;
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://localhost");
  res.setHeader("Cache-Control", "no-store");
  if (req.headers.host.startsWith("challenge.localhost")) { if (u.pathname === "/") challenges++; res.writeHead(403,{"Content-Type":"text/html"}); res.end("<title>Access denied</title>"); return; }
  if (u.pathname === "/") { home++; res.writeHead(200,{"Content-Type":"text/html"}); res.end(fixture); return; }
  if (u.pathname === "/choice") choices.push(u.searchParams.get("result"));
  if (["/collect/private-fixture-route", "/events", "/data"].includes(u.pathname)) {
    let body = ""; for await (const b of req) body += b;
    received.push({visit: home, path: u.pathname, query: u.searchParams.get("client"), header: req.headers["x-visitor"], cookie: req.headers.cookie, body});
  }
  res.writeHead(200,{"Content-Type":"text/plain"}); res.end("ok");
});
try {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port, sites = path.join(scratch,"sites.txt"), out = path.join(scratch,"out");
  fs.writeFileSync(sites, `http://publisher.localhost:${port}/\nhttp://challenge.localhost:${port}/\n`);
  const meta = await crawl({sites:[sites],limit:2,inner:false,settle:8000,timeout:20000,chrome:DEFAULT_CHROME,out,minutes:3,profiles:scratch,requireWitness:false});
  const shadow = fs.readFileSync(path.join(out,"shadow-endpoints.jsonl"),"utf8").split("\n").filter(Boolean).map(JSON.parse);
  // Print only fixture counts/statuses, never receiver values (even synthetic).
  console.log(JSON.stringify({status:meta.status, planned:meta.plannedTriplets, qualified:meta.qualifiedTriplets, homes:home,
    challengeLoads:challenges, receiverRequests:received.length, rejects:choices.filter(x=>x==="reject").length,
    accepts:choices.filter(x=>x==="accept").length, candidateSurfaces:[...new Set(shadow.map(r=>r.surface))].sort(), matrix:meta.matrix.map(r=>r.arms)}));
  assert.equal(meta.qualifiedTriplets,1); assert.equal(meta.plannedTriplets,2); assert.equal(meta.status,"partial");
  assert.equal(meta.rejectOnly,true); assert.equal(meta.profilesRemoved,true);
  assert.equal(home,3); assert.equal(challenges,1);
  assert.equal(received.length,9); assert.equal(choices.filter(x=>x==="accept").length,0); assert.equal(choices.filter(x=>x==="reject").length,3);
  const values = received.filter(r=>r.path.startsWith("/collect/")).map(r=>r.query);
  assert.equal(values.length,3); assert.ok(values[0] && values[0]===values[1] && values[0]!==values[2], "receiver equality across profiles");
  for (const name of ["query:client","header:x-visitor","cookie:fixture_id","body:nested.client","body:form_id"]) {
    const shape = shadow.find(r=>`${r.surface}:${r.key}`===name);
    assert.ok(shape && shape.firstParty>0 && shape.responseObserved>0 && !shape.crossSiteDay, `missing fixture shadow ${name}`);
  }
  for (const file of ["tokens.jsonl","requests.jsonl","shadow-endpoints.jsonl","run.json"]) {
    const text=fs.readFileSync(path.join(out,file),"utf8");
    assert.ok(values.every(v=>!text.includes(v))); assert.ok(!text.includes("private-fixture-route"));
    assert.ok(!text.includes('"digest"') && !text.includes('"keyId"'));
  }
  console.log("PASS: qualified first-party A1/A2/B1 receipts, five surfaces/fields, rejection, refused-cell retention, and no raw values.");
} finally {
  server.close(); fs.rmSync(scratch,{recursive:true,force:true});
}
