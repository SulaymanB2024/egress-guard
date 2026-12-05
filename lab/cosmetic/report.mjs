// Render the requested paired page table and screenshots. Unknown/refused pages
// are kept visible and excluded from fully qualified totals.
import fs from "node:fs";
import path from "node:path";
import {arms, usable, qualified, comparison, lossFlags} from "./metrics.mjs";
const dir = path.resolve(process.argv[2] || ".");
const record = JSON.parse(fs.readFileSync(path.join(dir, "audit.json"), "utf8"));
const names = ["Plain Chrome", "Standard before", "Standard after"];
const esc = s => String(s ?? "").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
const pages = record.sites.flatMap((s,i) => ["home","detail"].map(type => ({site:s, i, type, ...s[type]})));
const complete = pages.filter(p => arms.every(a => qualified(p.configs[a])));
const loaded = pages.filter(p => arms.every(a => usable(p.configs[a])));
const sums = (rows, arm) => ["ad","placeholder","overlay"].map(k => rows.reduce((n,p)=>n+p.configs[arm].audit[k],0));
const totalText = rows => arms.map((arm,i)=>`${names[i]}: ${sums(rows,arm).join(" / ")}`).join(" · ");
const coverageText = arms.map((arm,i)=>`${names[i]}: ${pages.filter(p=>p.configs[arm]).length} attempted, ${pages.filter(p=>usable(p.configs[arm])).length} loaded, ${pages.filter(p=>qualified(p.configs[arm])).length} scrolled/qualified`).join(" · ");
const zeroText = arms.map((arm,i)=>`${names[i]} ${complete.filter(p=>["ad","placeholder","overlay"].every(k=>p.configs[arm].audit[k]===0)).length}/${complete.length}`).join(" · ");
const controls = p => `${comparison(p.configs).basis}: ${lossFlags(p.configs).join(", ") || "No automatic loss flag"}`;
function cell(p, arm) {
  const c = p.configs[arm], hostname = new URL(p.site.home.url).hostname.replace(/^www\./,"");
  const prefix = `${String(p.i+1).padStart(2,"0")}-${hostname}-${p.type}-${arm}`;
  const images = ["top","bottom"].map(pos => {
    const f = `shots/${prefix}-${pos}.jpg`;
    return fs.existsSync(path.join(dir,f)) ? `<a href="${esc(f)}"><img loading="lazy" src="${esc(f)}" alt="${pos} screenshot"></a>` : "";
  }).join("");
  const review = c?.reviewNotes?.length ? `<div><small>${esc(c.reviewNotes.join(" · "))}</small></div>` : "";
  if(!usable(c)) return `<td class="unknown">${esc(c?.error||c?.refused||c?.auditError||(p.url?"Not measured":"No public detail found"))}${review}<div class="shots">${images}</div></td>`;
  const a = c.audit, v = comparison(p.configs).metrics[arms.indexOf(arm)];
  const off = a.cosmeticOff?.view, offFile = `shots/${prefix}-cosmetic-off.jpg`;
  const diagnostic = off ? `<div><small>Cosmetics off only: ${off.composedText ?? off.text} text · nav ${off.nav} · search ${off.search} · sign-in ${off.signIn} · cart ${off.cart}${fs.existsSync(path.join(dir,offFile))?` · <a href="${esc(offFile)}">screenshot</a>`:""}</small></div>` : "";
  return `<td><b>${a.ad} / ${a.placeholder} / ${a.overlay}</b><br><small>${v.comparedText} text · ${v.mainText??"–"} main · nav ${v.nav??"–"} · search ${v.search??"–"} · sign-in ${v.signIn??"–"} · cart ${v.cart??"–"}</small>${qualified(c)?"":'<br><small class="unknown">'+esc(c.visualIssue||"Scroll or selector coverage incomplete")+'</small>'}${review}${diagnostic}<div class="shots">${images}</div></td>`;
}
const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Egress cosmetic audit</title>
<style>body{font:14px/1.5 system-ui,sans-serif;color:#172121;margin:24px;background:#fff}h1,h2{line-height:1.15}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{padding:8px;border:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}th{background:#e9eeee;text-align:left;position:sticky;top:0}th:first-child{width:16%}th:last-child{width:12%}.shots{display:grid;grid-template-columns:1fr 1fr;gap:4px;margin-top:5px}.shots img{width:100%;height:auto;border:1px solid #eee}.unknown{color:#965b18}small{color:#555}</style>
<h1>Visible ads and reserved space — paired real pages</h1>
<p>Sample ${esc(record.sampleDate)} · Counts are ad candidates / persistent &gt;50 px ad gaps / ad-related or list-matched overlays. Plain Chrome uses the same Mac DNS/proxy; it has no companion. No login, consent or checkout action was taken. Native CSS, eligible procedural list matches, explicit labels and dedicated ad hosts are observed; unsupported selectors and inaccessible pages are not claimed as zero.</p>
${record.measurementNote ? `<p>${esc(record.measurementNote)}</p>` : ""}
<p><b>Fully qualified:</b> ${complete.length}/${pages.length} pages across all three arms. ${esc(totalText(complete))}.</p>
<p><b>Loaded in all three, including incomplete scrolls:</b> ${loaded.length}/${pages.length}. ${esc(totalText(loaded))}.</p>
<p><b>Coverage:</b> ${esc(coverageText)}.</p>
<p><b>Raw all-zero rows among qualified pages:</b> ${esc(zeroText)}. Manual review can identify additional reservations or protected editorial matches; see each row. This is not a universal zero-ads claim.</p>
<p>Click either screenshot to inspect its full-size top/bottom view. Text/control flags are review triggers, not proof of causality. <a href="per-page.tsv">Download full table</a>.</p>
<table><thead><tr><th>Site / page</th>${names.map(n=>`<th>${n}</th>`).join("")}<th>Content check</th></tr></thead><tbody>
${pages.map(p=>`<tr><td><b>${esc(new URL(p.site.home.url).hostname)}</b><br>${p.type}<br>${p.url?`<a href="${esc(p.url)}">${esc(new URL(p.url).pathname)}</a>`:"No public detail"}</td>${arms.map(a=>cell(p,a)).join("")}<td>${esc(controls(p))}</td></tr>`).join("")}
</tbody></table></html>`;
fs.writeFileSync(path.join(dir,"report.html"),html,{mode:0o600}); console.log(`Report: ${path.join(dir,"report.html")}; qualified ${complete.length}, loaded ${loaded.length}`);
