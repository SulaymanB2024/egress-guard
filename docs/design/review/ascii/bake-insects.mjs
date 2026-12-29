// Rasterises insect-masters.mjs in headless Chrome and writes the packed character maps into browser/bugs.js, between
// the BAKED markers. Run after editing a master: node docs/design/review/ascii/bake-insects.mjs
import fs from "node:fs";import os from "node:os";import path from "node:path";
import {launch} from "../../../../tests/browser/cdp.mjs";
import {MASTERS} from "./insect-masters.mjs";
const N = 72;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bake-"));
const c = launch({profile, args: ["--disable-gpu"]});
const {targetId} = await c.cdp("Target.createTarget", {url: "about:blank"});
const {sessionId} = await c.cdp("Target.attachToTarget", {targetId, flatten: true});
const out = {};
for (const [name, {art, legs}] of Object.entries(MASTERS)) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="${N * 8}" height="${N * 8}" shape-rendering="crispEdges">${art}</svg>`;
  const {result} = await c.cdp("Runtime.evaluate", {awaitPromise: true, returnByValue: true, expression: `(async()=>{
    const im=new Image();im.src="data:image/svg+xml,"+encodeURIComponent(${JSON.stringify(svg)});await im.decode();
    const S=${N * 8},v=document.createElement("canvas");v.width=v.height=S;const g=v.getContext("2d",{willReadFrequently:true});g.drawImage(im,0,0);const d=g.getImageData(0,0,S,S).data;
    const cls=(i)=>d[i+3]<128?0:d[i]>128?(d[i+1]>128?4:3):(d[i+1]>128?2:1);let s="";
    for(let y=0;y<${N};y++)for(let x=0;x<${N};x++){const n=[0,0,0,0,0];for(let b=0;b<8;b++)for(let a=0;a<8;a++)n[cls(((y*8+b)*S+x*8+a)*4)]++;
      // A thin gap must survive: it wins at a third of the cell.
      s+=n[4]>21?4:n[2]>21?2:n.indexOf(Math.max(...n));}return s;})()`}, sessionId);
  // Run length: one letter per run, class in fifths of the alphabet block. a-e are runs of 1, f-j of 2, and so on.
  const cells = result.value; let packed = "";
  for (let i = 0; i < cells.length;) { let n = 1; while (i + n < cells.length && cells[i + n] === cells[i]) n++;
    for (let left = n; left;) { const k = Math.min(18, left); packed += String.fromCharCode(33 + (k - 1) * 5 + Number(cells[i])).replace("\\", "~"); left -= k; } i += n; }
  out[name] = {map: packed, legs};
}
await c.close(); fs.rmSync(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 200});
const js = `  const N = ${N};\n  const BAKED = {\n${Object.entries(out).map(([k, v]) => `    ${k}: {map: ${JSON.stringify(v.map)},\n      legs: ${JSON.stringify(v.legs)}},`).join("\n")}\n  };`;
const file = process.argv[2] || new URL("../../../../browser/bugs.js", import.meta.url).pathname;
const src = fs.readFileSync(file, "utf8");
if (!/\/\* BAKED \*\/[\s\S]*\/\* END \*\//.test(src)) throw new Error("no BAKED markers");
fs.writeFileSync(file, src.replace(/\/\* BAKED \*\/[\s\S]*\/\* END \*\//, () => `/* BAKED */\n${js}\n  /* END */`));
console.log(Object.entries(out).map(([k, v]) => `${k} ${v.map.length}`).join(", "));
process.exit(0);
