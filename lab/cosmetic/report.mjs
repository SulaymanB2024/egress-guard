// Render the requested paired page table and screenshots. Unknown/refused pages
// are kept visible and excluded from fully qualified totals.
import fs from "node:fs";
import path from "node:path";
const dir = path.resolve(process.argv[2] || ".");
const record = JSON.parse(fs.readFileSync(path.join(dir, "audit.json"), "utf8"));
const arms = ["chrome", "standard-before", "standard-after"];
const names = ["Plain Chrome", "Standard before", "Standard after"];
const esc = s => String(s ?? "").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
const usable = c => c && !c.error && !c.refused && !c.auditError && c.audit;
const qualified = c => usable(c) && !c.visualIssue && c.audit.bottomReached && !c.audit.nodeLimit && !c.audit.proceduralOverflow &&
  !(c.audit.settledPolicy?.observed && (!c.audit.settledPolicy.ready || c.audit.settledPolicy.pending));
const view = c => c.audit.settledTop || c.audit.bottom || c.audit.top;
const pages = record.sites.flatMap((s,i) => ["home","detail"].map(type => ({site:s, i, type, ...s[type]})));
const complete = pages.filter(p => arms.every(a => qualified(p.configs[a])));
const loaded = pages.filter(p => arms.every(a => usable(p.configs[a])));
const sums = (rows, arm) => ["ad","placeholder","overlay"].map(k => rows.reduce((n,p)=>n+p.configs[arm].audit[k],0));
const totalText = rows => arms.map((arm,i)=>`${names[i]}: ${sums(rows,arm).join(" / ")}`).join(" · ");
function controls(p) {
  if (!arms.every(a => usable(p.configs[a]))) return "Not comparable";
  const [a,b,c] = arms.map(k => view(p.configs[k])), flags = [];
  const textOf = v => v.composedText ?? v.text;
  if(textOf(a)>500 && textOf(c)<.8*textOf(a)) flags.push("text below Chrome");
  if(a.mainText>500&&c.mainText<.7*a.mainText) flags.push("main text below Chrome");
  if(a.nav>=5&&c.nav<.8*a.nav)flags.push("navigation count lower");
  if(a.headings>=3&&c.headings<.6*a.headings)flags.push("headings count lower");
  for(const k of ["nav","search","signIn","cart"]) if(Math.max(a[k],b[k])>0&&c[k]===0) flags.push(k+" absent");
  if(arms.some(k=>p.configs[k].visualIssue))flags.push("visual comparison incomplete");
  return flags.length ? flags.join(", ") : "No automatic loss flag";
}
function cell(p, arm) {
  const c = p.configs[arm], hostname = new URL(p.site.home.url).hostname.replace(/^www\./,"");
  const prefix = `${String(p.i+1).padStart(2,"0")}-${hostname}-${p.type}-${arm}`;
  const images = ["top","bottom"].map(pos => {
    const f = `shots/${prefix}-${pos}.jpg`;
    return fs.existsSync(path.join(dir,f)) ? `<a href="${esc(f)}"><img loading="lazy" src="${esc(f)}" alt="${pos} screenshot"></a>` : "";
  }).join("");
  const review = c?.reviewNotes?.length ? `<div><small>${esc(c.reviewNotes.join(" · "))}</small></div>` : "";
  if(!usable(c)) return `<td class="unknown">${esc(c?.error||c?.refused||c?.auditError||(p.url?"Not measured":"No public detail found"))}${review}<div class="shots">${images}</div></td>`;
  const a = c.audit, v = view(c);
  return `<td><b>${a.ad} / ${a.placeholder} / ${a.overlay}</b><br><small>${v.composedText ?? v.text} text · ${v.mainText} main · nav ${v.nav} · search ${v.search} · sign-in ${v.signIn} · cart ${v.cart}</small>${qualified(c)?"":'<br><small class="unknown">'+esc(c.visualIssue||"Scroll or selector coverage incomplete")+'</small>'}${review}<div class="shots">${images}</div></td>`;
}
const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Egress cosmetic audit</title>
<style>body{font:14px/1.5 system-ui,sans-serif;color:#172121;margin:24px;background:#fff}h1,h2{line-height:1.15}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{padding:8px;border:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}th{background:#e9eeee;text-align:left;position:sticky;top:0}th:first-child{width:16%}th:last-child{width:12%}.shots{display:grid;grid-template-columns:1fr 1fr;gap:4px;margin-top:5px}.shots img{width:100%;height:auto;border:1px solid #eee}.unknown{color:#965b18}small{color:#555}</style>
<h1>Visible ads and reserved space — paired real pages</h1>
<p>Sample ${esc(record.sampleDate)} · Counts are ad candidates / persistent &gt;50 px ad gaps / ad-related or list-matched overlays. Plain Chrome uses the same Mac DNS/proxy; it has no companion. No login, consent or checkout action was taken. Native CSS, eligible procedural list matches, explicit labels and dedicated ad hosts are observed; unsupported selectors and inaccessible pages are not claimed as zero.</p>
<p><b>Fully qualified:</b> ${complete.length}/${pages.length} pages across all three arms. ${esc(totalText(complete))}.</p>
<p><b>Loaded in all three, including incomplete scrolls:</b> ${loaded.length}/${pages.length}. ${esc(totalText(loaded))}.</p>
<p>Click either screenshot to inspect its full-size top/bottom view. Text/control flags are review triggers, not proof of causality. <a href="per-page.tsv">Download full table</a>.</p>
<table><thead><tr><th>Site / page</th>${names.map(n=>`<th>${n}</th>`).join("")}<th>Content check</th></tr></thead><tbody>
${pages.map(p=>`<tr><td><b>${esc(new URL(p.site.home.url).hostname)}</b><br>${p.type}<br>${p.url?`<a href="${esc(p.url)}">${esc(new URL(p.url).pathname)}</a>`:"No public detail"}</td>${arms.map(a=>cell(p,a)).join("")}<td>${esc(controls(p))}</td></tr>`).join("")}
</tbody></table></html>`;
fs.writeFileSync(path.join(dir,"report.html"),html,{mode:0o600}); console.log(`Report: ${path.join(dir,"report.html")}; qualified ${complete.length}, loaded ${loaded.length}`);
