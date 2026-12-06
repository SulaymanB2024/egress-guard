import {page} from "../suite/engine.mjs";
import {send, html, js, readBody} from "../lib/server.mjs";
import {PRE, LATE, BODY} from "./artifact.mjs";

const labels = ["pre", "preControl", "lateKnown", "lateUnknown", "lateControl", "bodyKnown", "bodyUnknown", "bodyWrongLeaf", "bodyOtherPath"];
export function extraFixtures(marker) {
  let receipts = Object.fromEntries(labels.map(k=>[k,0]));
  let attempt = "", hit = {}, finished = false;
  function receiver(label, hasIdentifier) {
    if (!labels.includes(label)) throw Error("unknown fixture label");
    hit[label]=(hit[label]||0)+1;
    if (hasIdentifier) receipts[label]++;
  }
  function handle(req,res,url) {
    const host=url.hostname, route=url.pathname;
    if (host === BODY && route === "/managed-start") {
      const tag=url.searchParams.get("attempt");
      if (tag !== attempt) return false;
      const script = (host,path,label) => `<script src="https://${host}${path}?attempt=${tag}&amp;marker=${marker}&amp;label=${label}"></script>`;
      const post = `<script>
const packet = ${JSON.stringify(marker)};
function transmit(label, path, body) {
  return fetch(path+"?attempt="+${JSON.stringify(tag)}+"&label="+label,{method:"POST",
    headers:{"Content-Type":"application/json"},body:JSON.stringify(body),cache:"no-store"})
    .then(r=>({label,ok:r.ok})).catch(()=>({label,ok:false}));
}
addEventListener("load",async()=>{
  window.__postResults=await Promise.all([
    transmit("bodyKnown","/report",{envelope:{lab_id:packet}}),
    transmit("bodyUnknown","/report",{envelope:{lab_id:"different-synthetic-marker"}}),
    transmit("bodyWrongLeaf","/report",{outside:{lab_id:packet}}),
    transmit("bodyOtherPath","/other-report",{envelope:{lab_id:packet}})
  ]);
  labDone({scripts:window.__ran,posts:window.__postResults});
});
</script>`;
      html(res,page("Managed request receiver fixture",`<script>window.__ran=[];</script>${script(PRE,"/block.js","pre")}
        ${script(PRE,"/normal.js","preControl")}${script(LATE,"/known.js","lateKnown")}
        ${script(LATE,"/unknown.js","lateUnknown")}${script(LATE,"/ordinary.js","lateControl")}${post}`,{waits:1}));
      return true;
    }
    if ([PRE,LATE].includes(host) && url.searchParams.get("attempt")===attempt && req.method==="GET") {
      const expected = host===PRE ? {"/block.js":"pre","/normal.js":"preControl"} :
        {"/known.js":"lateKnown","/unknown.js":"lateUnknown","/ordinary.js":"lateControl"};
      const label=expected[route];
      if (!label || url.searchParams.get("label")!==label) return false;
      receiver(label,url.searchParams.get("marker")===marker);
      js(res,`window.__ran.push(${JSON.stringify(label)});`,["lateKnown","lateUnknown"].includes(label)?{server:"hoothoot/fixture"}:{});
      return true;
    }
    if(host===BODY && ["/report","/other-report"].includes(route) && url.searchParams.get("attempt")===attempt && req.method==="POST") {
      const label=url.searchParams.get("label");
      if (!labels.includes(label) || !label.startsWith("body")) return false;
      // Receiver oracle inspects only the known synthetic control values,
      // stores counts, and never returns/logs a request body or identifier.
      return readBody(req,16384).then(text=>{
        let value; try { value=JSON.parse(text); } catch { send(res,400,"text/plain","invalid fixture"); return true; }
        const present = label==="bodyUnknown" ? value?.envelope?.lab_id==="different-synthetic-marker" :
          label==="bodyWrongLeaf" ? value?.outside?.lab_id===marker : value?.envelope?.lab_id===marker;
        receiver(label,present);
        send(res,200,"application/json","{}");
        return true;
      });
    }
    return false;
  }
  function begin(tag) {
    receipts=Object.fromEntries(labels.map(k=>[k,0])); hit={}; attempt=tag; finished=false;
    return `https://${BODY}/managed-start?attempt=${tag}`;
  }
  function finish(state) {
    if(finished) throw Error("fixture already finished"); finished=true;
    if(!state || !Array.isArray(state.scripts) || !Array.isArray(state.posts)) throw Error("fixture execution incomplete");
    return {receipts:{...receipts},contacts:Object.fromEntries(labels.map(k=>[k,hit[k]||0])),scripts:[...state.scripts].sort(),
      posts:Object.fromEntries(state.posts.map(p=>[p.label,p.ok]))};
  }
  return {begin,finish,handle};
}

export function checkFixture(arm,result) {
  // Unknown late URI is intentionally NOT moved early. A request with an
  // unforeseen response predicate is already at the receiver, in both arms.
  const wanted = {
    pre:arm==="chrome"?1:0, preControl:1, lateKnown:arm==="managed"?0:1, lateUnknown:1, lateControl:1,
    bodyKnown:arm==="managed"?0:1, bodyUnknown:1, bodyWrongLeaf:1, bodyOtherPath:1,
  };
  const wantedScripts = arm==="chrome"?["pre","preControl","lateKnown","lateUnknown","lateControl"]:["preControl","lateControl"];
  const wantedPosts={bodyKnown:arm!=="managed",bodyUnknown:true,bodyWrongLeaf:true,bodyOtherPath:true};
  return labels.every(label=>result.receipts[label]===wanted[label]&&result.contacts[label]===wanted[label]) &&
    JSON.stringify(result.scripts)===JSON.stringify(wantedScripts.sort()) &&
    Object.entries(wantedPosts).every(([label,ok])=>result.posts[label]===ok);
}
