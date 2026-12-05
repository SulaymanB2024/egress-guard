// Render the requested paired page table and screenshots. Unknown/refused pages
// are kept visible and excluded from fully qualified totals.
import fs from "node:fs";
import path from "node:path";
import {arms, usable, qualified, matchedSample, comparison, lossFlags} from "./metrics.mjs";
const dir = path.resolve(process.argv[2] || ".");
const record = JSON.parse(fs.readFileSync(path.join(dir, "audit.json"), "utf8"));
const names = ["Plain Chrome", "Standard before", "Standard after"];
const esc = s => String(s ?? "").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
const pages = record.sites.flatMap((s,i) => ["home","detail"].map(type => ({site:s, i, type, ...s[type]})));
const comparable = pages.filter(p => matchedSample(p.configs));
const complete = comparable.filter(p => arms.every(a => qualified(p.configs[a])));
const standardPairs = pages.filter(p => matchedSample(p.configs, ["standard-before", "standard-after"]));
const loaded = pages.filter(p => arms.every(a => usable(p.configs[a])));
const sums = (rows, arm, placements = false) => ["ad","placeholder","overlay"].map(k => rows.reduce((n,p)=>n+(placements ? p.configs[arm].audit.placements?.[k] ?? 0 : p.configs[arm].audit[k]),0));
const totalText = (rows, placements = false) => arms.map((arm,i)=>`${names[i]}: ${sums(rows,arm,placements).join(" / ")}`).join(" · ");
const coverageText = arms.map((arm,i)=>`${names[i]}: ${pages.filter(p=>p.configs[arm] && !p.configs[arm].excluded).length} attempted, ${pages.filter(p=>p.configs[arm]?.excluded).length} prior refusals retained, ${pages.filter(p=>usable(p.configs[arm])).length} loaded, ${pages.filter(p=>qualified(p.configs[arm])).length} full scroll`).join(" · ");
const zeroText = arms.map((arm,i)=>`${names[i]} ${complete.filter(p=>["ad","placeholder","overlay"].every(k=>p.configs[arm].audit[k]===0)).length}/${complete.length}`).join(" · ");
const controls = p => `${comparison(p.configs).basis}: ${lossFlags(p.configs).join(", ") || "No automatic loss flag"}`;
const priorReasons = new Map();
for (const p of pages.filter(p=>p.priorComparable===false)) {
  const statuses = p.priorStatus || [], reasons = statuses.filter(s=>s!=="ok");
  const reason = reasons.every(s=>s===reasons[0]) ? reasons[0] : reasons.join(" / ");
  priorReasons.set(reason,(priorReasons.get(reason)||0)+1);
}
const currentReasons = new Map();
function failureReason(c) {
  if (!c) return "Not measured";
  const reason = c.refused || c.error || c.auditError || c.visualIssue;
  if (reason) return reason;
  if (c.audit?.nodeLimit) return "DOM measurement limit";
  if (c.audit?.proceduralOverflow) return "Selector measurement limit";
  if (!c.audit?.sampleComplete && !c.audit?.bottomReached) return "Scroll or rendering incomplete";
  const policy = c.audit?.settledPolicy;
  if (policy?.observed && (!policy.ready || policy.pending)) return "Cosmetic policy incomplete";
  return null;
}
for(const p of pages) if(!matchedSample(p.configs)) {
  const reasons=[...new Set(arms.map(a=>failureReason(p.configs[a])).filter(Boolean))];
  const reason=reasons.join(" / ") || "Different public route or comparison method";
  currentReasons.set(reason,(currentReasons.get(reason)||0)+1);
}
function cell(p, arm) {
  const c = p.configs[arm], hostname = new URL(p.site.home.url).hostname.replace(/^www\./,"");
  const prefix = `${String(p.i+1).padStart(2,"0")}-${hostname}-${p.type}-${arm}`;
  const images = ["initial","top","middle","bottom",...Array.from({length:7},(_,i)=>`scroll-${i+1}`),...Array.from({length:7},(_,i)=>`prompt-${i+1}`)].map(pos => {
    const f = `shots/${prefix}-${pos}.jpg`;
    return fs.existsSync(path.join(dir,f)) ? `<a href="${esc(f)}"><img loading="lazy" src="${esc(f)}" alt="${pos} screenshot"></a>` : "";
  }).join("");
  const review = c?.reviewNotes?.length ? `<div><small>${esc(c.reviewNotes.join(" · "))}</small></div>` : "";
  if(!usable(c)) return `<td class="unknown">${esc(c?.error||c?.refused||c?.auditError||(p.url?"Not measured":"No public detail found"))}${review}<div class="shots">${images}</div></td>`;
  const a = c.audit, v = comparison(p.configs).metrics[arms.indexOf(arm)];
  const off = a.cosmeticOff?.view, offFile = `shots/${prefix}-cosmetic-off.jpg`;
  const dismissal = (a.consent ? `<div><small>Dismissed: ${esc(a.consent)}</small></div>` : "") + (c.reviewedCanonicalRoute ? `<div><small>Reviewed canonical path ${esc(c.finalPath)}</small></div>` : "") + (c.buildId ? `<div><small>Build ${esc(c.buildId.slice(0,8))}</small></div>` : "");
  const diagnostic = off ? `<div><small>Cosmetics off only: ${off.composedText ?? off.text} text · nav ${off.nav} · search ${off.search} · sign-in ${off.signIn} · cart ${off.cart}${fs.existsSync(path.join(dir,offFile))?` · <a href="${esc(offFile)}">screenshot</a>`:""}</small></div>` : "";
  return `<td><b>${a.ad} / ${a.placeholder} / ${a.overlay}</b>${a.placements?`<br><small>Placement evidence ${a.placements.ad} / ${a.placements.placeholder} / ${a.placements.overlay}</small>`:""}<br><small>${v.comparedText} text · ${v.mainText??"–"} main · nav ${v.nav??"–"} · search ${v.search??"–"} · sign-in ${v.signIn??"–"} · cart ${v.cart??"–"}</small>${qualified(c)?"":'<br><small class="unknown">'+esc(c.visualIssue||(a.sampleComplete?`Sampled ${a.screenLimit} screens` : "Scroll or selector coverage incomplete"))+'</small>'}${review}${dismissal}${diagnostic}<div class="shots">${images}</div></td>`;
}
const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Egress cosmetic audit</title>
<style>body{font:14px/1.5 system-ui,sans-serif;color:#172121;margin:24px;background:#fff}h1,h2{line-height:1.15}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{padding:8px;border:1px solid #ddd;vertical-align:top;overflow-wrap:anywhere}th{background:#e9eeee;text-align:left;position:sticky;top:0}th:first-child{width:16%}th:last-child{width:12%}.shots{display:grid;grid-template-columns:1fr 1fr;gap:4px;margin-top:5px}.shots img{width:100%;height:auto;border:1px solid #eee}.unknown{color:#965b18}small{color:#555}</style>
<h1>Visible ads and reserved space — paired real pages</h1>
<p>Sample ${esc(record.sampleDate)} · Counts are ad candidates / observed &gt;50 px ad gaps / ad-related or list-matched overlays. Plain Chrome uses the same Mac DNS/proxy with no companion. Placement evidence requires a reviewed structure, an ad-slot marker, a dedicated ad host, or a substantial explicitly labelled placement. List-only candidates may include editorial content. No login or checkout action was taken.</p>
${record.measurementNote ? `<p>${esc(record.measurementNote)}</p>` : ""}
${record.stopped ? `<p class="unknown">Audit paused: ${esc(record.stopped)}. Unmeasured pages remain in the table.</p>` : ""}
${record.priorComparison ? `<p><b>Round one, ${record.priorComparison.pages} fully comparable:</b> ${esc(record.priorComparison.before.join(" / "))} → ${esc(record.priorComparison.after.join(" / "))}. Gaps increased on ${record.priorComparison.gapIncreases.map(p=>`${esc(new URL(p.url).hostname)} (${p.before} → ${p.after})`).join(" and ")}.</p><details><summary>Examples of the reserved boxes left in round one</summary><ul>${record.priorComparison.gapIncreases.map(p=>`<li>${esc(new URL(p.url).hostname)} · ${esc((p.examples || []).join("; "))}</li>`).join("")}</ul></details>` : ""}
<p><b>Comparable on the same measurement:</b> ${comparable.length}/${pages.length} pages across all three arms, including ${complete.length} with full scroll. Candidates: ${esc(totalText(comparable))}.</p>
<p><b>Standard before/after pairs:</b> ${standardPairs.length}/${pages.length}; ${esc(names[1])} ${sums(standardPairs,"standard-before").join(" / ")} · ${esc(names[2])} ${sums(standardPairs,"standard-after").join(" / ")}. Pairs with an unavailable Chrome control retain their content-check warning.</p>
${pages.some(p=>p.priorComparable != null)?`<p><b>Previously incomplete pages recovered:</b> ${comparable.filter(p=>p.priorComparable===false).length}/${pages.filter(p=>p.priorComparable===false).length}. Prior fully comparable pages retained in this sample: ${comparable.filter(p=>p.priorComparable===true).length}/${pages.filter(p=>p.priorComparable===true).length}.</p>`:""}
${priorReasons.size?`<details><summary>Round-one comparison failures by observed reason</summary><ul>${[...priorReasons].sort((a,b)=>b[1]-a[1]).map(([reason,count])=>`<li>${count} · ${esc(reason)}</li>`).join("")}</ul></details>`:""}
${currentReasons.size?`<details><summary>Current unmatched pages by observed reason</summary><ul>${[...currentReasons].sort((a,b)=>b[1]-a[1]).map(([reason,count])=>`<li>${count} · ${esc(reason)}</li>`).join("")}</ul></details>`:""}
${record.schema >= 2 ? `<p><b>Placement evidence on the comparable pages:</b> ${esc(totalText(comparable, true))}.</p>` : ""}
<p><b>Fully scrolled and qualified:</b> ${complete.length}/${pages.length} pages. ${esc(totalText(complete))}.</p>
<p><b>Loaded in all three, including incomplete scrolls:</b> ${loaded.length}/${pages.length}. ${esc(totalText(loaded))}.</p>
<p><b>Coverage:</b> ${esc(coverageText)}.</p>
<p><b>Raw all-zero rows among qualified pages:</b> ${esc(zeroText)}. Manual review can identify additional reservations or protected editorial matches; see each row. This is not a universal zero-ads claim.</p>
<p>Open a screenshot to inspect the full-size view. Text and control flags identify pages requiring visual review. <a href="per-page.tsv">Download full table</a>.</p>
<table><thead><tr><th>Site / page</th>${names.map(n=>`<th>${n}</th>`).join("")}<th>Content check</th></tr></thead><tbody>
${pages.map(p=>`<tr><td><b>${esc(new URL(p.site.home.url).hostname)}</b><br>${p.type}<br>${p.url?`<a href="${esc(p.url)}">${esc(new URL(p.url).pathname)}</a>`:"No public detail"}</td>${arms.map(a=>cell(p,a)).join("")}<td>${esc(controls(p))}</td></tr>`).join("")}
</tbody></table></html>`;
fs.writeFileSync(path.join(dir,"report.html"),html,{mode:0o600}); console.log(`Report: ${path.join(dir,"report.html")}; comparable ${comparable.length}, full scroll ${complete.length}, loaded ${loaded.length}`);
