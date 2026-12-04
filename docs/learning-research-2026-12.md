# Non-LLM tracker/ad/malware blocking: state of the art distilled (2026-12-01, refreshed 2026-12-04)
Verified = seen in a search/fetch this session. "(mem)" = from memory, not re-verified; check before relying.

## Refresh, Dec 4 2026: what is newer or was missed
Swept PETS 2025-26, USENIX Security 2025-26, NDSS 2026, IEEE S&P 2026, WWW 2025-26, IMC 2025, CCS 2025, RAID/eCrime 2025
and arXiv to Dec 2026, abstract-level unless noted; check a number before quoting it. Fit = our rules: no LLMs, local only,
enforced as lists or DNR rules, proxy p99 <= 1 ms, no page-load regression.

Identifiers and first-party tracking:
- **Böttger, Khouja, Pohlmann, Demir, Urban, "From Third-Party to First-Party" (arXiv 2606.16720, 2026).** Identifier rule
  from repeated crawls: the value lives over 90 days, has at least 8 bytes, is unique per crawl profile and at most 60%
  similar across profiles. FP-Growth over query-key itemsets plus Fisher's exact test mints EasyList-format rules: 181
  rules flag 63% of first-party tracking URLs the lists missed, about 3% false positives, 1 of 2,300 sites broken.
  EasyList and EasyPrivacy match only 27.5% of first-party tracking script URLs. Code Apache-2.0. Fit: adopt offline.
- **SST-Guard (Jazlan et al., arXiv 2604.27497; PETS 2026 poster).** Server-side Google Analytics: one logistic
  regression per value surface (request parameters, cookies, window variables) on value templates, F1 0.979, ONNX in an
  MV3 extension. EasyPrivacy blocks 93.5% of server-side GA but misses Stape's base64 paths (223 domains); A/AAAA records
  carry 73.5% of first-party deployments, CNAMEs only 26.5%, so CNAME matching misses most. An outside audit reproduced
  its features only in part (79%, then 87.5%). No LICENSE in the repo: reimplement, don't copy. Fit: adopt the method.
- **Calzavara et al., PoPETs 2026(4), syntactic matching vs taint tracking.** Syntactic identifier matching has both false
  positives and misses; Foxhound taint tracking (MIT) finds flows it misses. Fit: an offline audit of our labels only.
- **Seeds for identifier names:** Smith et al. (arXiv 2609.02069): extended identifiers on 83.8% of sites, 18 providers
  carry 99.4%; Dao et al. PoPETs 2026(2): gclid kept as a first-party cookie by 64 of 76 advertisers; Rasaii et al.
  PoPETs 2025(4): 1.3% of tracking cookies partitioned; CookieGuard (IMC 2025): scripts read cookies they did not set
  on 56% of sites (no licence shown).
- **Wire signatures (practitioner sources, checked against EasyPrivacy 202612042023):** Google tag gateway
  (`/<prefix>/g/collect?v=2&tid=G-`, `/<prefix>/gtag/js?id=G-`, forwarded to `G-xxx.fps.goog`); Stape base64 of
  `/g/collect?v=2&tid=G-` (three alignments: `Y29sbGVjdD92PTImdGlkPUct`, `L2NvbGxlY3Q/dj0yJnRpZD1H`,
  `Zy9jb2xsZWN0P3Y9MiZ0aWQ9Ry`); Fingerprint v4 `/<random>/web/v4/<20-char key>` (shipped in Standard, PR #69); Ad-Shield
  loaders (`html-load.com/core.js`, fallbacks) and Admiral's two-word `.com` names across unrelated publishers.
- **Skip:** AdVersa (WWW 2026; F1 0.98, 0.915 on unseen domains; MIT code, CC BY data, but embeddings and an H2O
  server): use its unseen-domain split as a benchmark only. DNR response-header conditions: evaluated after headers
  arrive, so they cannot block. "Beyond the Request" (PoPETs 2025, response headers): too late in the request.
- **Anti-adblock:** no peer-reviewed 2025-26 work found; the newest is 2018. Our Admiral rules are ahead of the literature.

Data, labels and thresholds:
- **SoK (IEEE S&P 2026):** lists as labels are circular; use behavioural evidence, hand-corrected ground truth,
  threshold-free metrics and real-site breakage tests. Duumviri, PURL and AdFlush reproduce cleanly.
- **CookieGraph's three-way labels:** positive, negative, and "unknown" (a list hit without evidence), dropped from
  training and evaluation.
- **Learn-then-Test (Ann. Appl. Stat. 2025):** a threshold with precision guaranteed at a chosen confidence
  (Clopper-Pearson, descending thresholds). A clean 95% bound needs about 59 hits with no false positive. Count
  distinct domains, not requests.
- **Crawl bias:** headless Chromium is soft-blocked on 15% of sites vs 7% for other setups (Gundelach 2026); crawls
  miss 45% of the fingerprinting real users meet (WWW 2025). Inner pages differ from landing pages; sample 1 landing and
  several inner pages, revisit, and add tail sites. Keep the owner's own browsing as a separate evaluation slice.

Domains, list lag and malware:
- **DomainDynamics (CCNC 2025, arXiv 2410.02096):** label malicious only if used in an attack within N days of the
  observation point; 82.6% detected within 7 days at 0.41% FPR. Adopt the labelling rule.
- **TESSERACT follow-up (arXiv 2506.23814):** time-split rules are necessary but not enough; report area-under-time over
  several split dates.
- **INFERMAL / CCS 2025 (arXiv 2512.01391):** cheaper registration +49% malicious, registrar API access +401%,
  verified contacts -70%: static priors at no inference cost. **COBRA** (SECRYPT 2026): same-day name-template clusters.
  **CyberCane** (arXiv 2604.23563): a 1%-FPR threshold ran at 20-23% after drift; recalibrate monthly on a recent
  benign window. Exclude parking and sinkhole IPs from IP-reputation features (RAID 2025).
- **Independence for T3:** a model trained on the lists plus a list hit is not two independent signals. Use a name view
  and a hosting/registration view, and sinkhole when both agree. Free feeds: WhoisDS NRD names (reuse allowed),
  self-hosted CertStream (MIT) for first sight.

### Ranking, Dec 4 2026 (gain over strong lists x fit; done items dropped)
1. **Behaviour-labelled identifier detector** from a differential crawl (Böttger's rule, SST-Guard's model class). It
   cuts the runtime rule's false positives and finds identifiers it misses, for the learner, link decorations,
   first-party cookies and the real-sites scoreboard. In progress (research log below).
2. **First-party and server-side tracking signatures** compiled to DNR rules: tag gateway paths, Stape base64,
   server-side GA collect on first-party hosts; false positives checked on the crawl.
3. **Query-key itemset rules** (Böttger) mined from the crawl with list labels plus identifier evidence.
4. **URL classifier fed by the crawl**, with three-way labels and a Learn-then-Test threshold, so it either earns a
   bound or stays off honestly.
5. **Rotating ad-recovery domains** (Admiral, Ad-Shield) by structure and cross-publisher co-occurrence.
6. **Malware domains:** horizon labels with a maturation window, registrar/TLD priors, hosting features without passive
   DNS, two views for T3, monthly recalibration.
7. Earlier items still open: TrackerSift ratio and a Duumviri-style breakage oracle; FP-Inspector-lite; Khaleesi chains.

## Research log (what was tried, the numbers, what was dropped)
- 2026-12-04, identifier detector (ranking item 1): shipped for query values; cookies and body values keep the hand rules.
  - Data: two differential crawls (learn/idcrawl), 201 sites, 10,911 labelled values, 1,101 persistent, 301 receiving parties. Labels by behaviour: the same value on a revisit and a different one in a second profile.
  - Model: logistic regression on 50 value-shape and key-name features plus 321 key-name words (each seen with 3+ parties), folds grouped by receiving party. Threshold per surface set to match the hand rules' recall, so the gain shows as precision. Best-F1 thresholds were too strict: query recall 0.26, and query evidence never marked a tracker.
  - Query values, cross-validated on both crawls: precision 0.149 vs the rules' 0.076 at the same recall 0.667. Trained on crawl 1, tested on crawl 2: precision 0.30 vs 0.08, recall 0.61 vs 0.69, F1 0.40 vs 0.15.
  - Per party, each party held out: the rules mark 11 true and 26 false parties, the model 10 true and 18 false. The one lost (demdex.net) was marked by the rules through a value that was not an identifier; the model scores its real one (`d_mid`) at 0.90.
  - Kept the rules: cookies, where on the held-out crawl the rules scored F1 0.70 vs 0.63 and the model lost a true party; body values, ahead in one evaluation and behind in two. The rules' non-identifier names (`v`, `w`, `page`...) still veto the model: 48 fewer false and 7 fewer true positives, mostly `v`.
  - Dropped: gradient-boosted trees (PR-AUC about 0.03 better, not worth the size in the extension), separate models per surface (worse).
  - Cost: 7.4 µs instead of 6.9 µs per request with nine query parameters in the extension worker, off the proxy path.
  - Next: learn.id_nightly crawls 25 sites a night and records the model's and the rules' precision and recall as idmodel.*. Retraining stays a reviewed change.

## Techniques (Dec 1; what / features / model / reported numbers / open? / vantage / cost)
- AdGraph (Iqbal, IEEE S&P 2020, arXiv 1805.09155): request classification on a page-execution graph (DOM+JS+network). Structural + content features, random forest. Original 95.3% acc / 89.1% P / 86.6% R; WebGraph authors reproduce 92.3/88.9/92.1. Needs Chromium Blink/V8 patches -> not usable in an MV3 extension. Evadable: 8.7% alone, 96.6% if colluding with first party (WebGraph paper). Vantage: none directly (c gets only a thin slice: initiator chain from webRequest, DOM position via content script).
- WebGraph (Siby, USENIX Sec 2022, arXiv 2107.11309): AdGraph successor, adds information-flow edges (storage/cookie/URL-param flows), robust w/o content features. 94.3% acc / 92.2% P / 94.1% R; adversary success ~8%. Crawler-based (OpenWPM patch). Code open (Zenodo/GitHub, license not confirmed). Fits (c) only as an offline crawler that mints labels/rules, not inference.
- PageGraph (Brave): Blink/V8 instrumentation producing a page graph (GraphML); MPL-2.0 (brave repos). Substrate for AdGraph-style features; a data collector for offline crawl, not on-device inference.
- Khaleesi (Iqbal, USENIX Sec 2022): classifies whole request chains (sequence context), catches chains that bypass per-request blockers. OpenWPM-collected HTTP+JS chains; artifact on uiowa-irl.github.io/Khaleesi, data on Zenodo. (c): initiator/redirect chains are available from webRequest (initiator, redirect events) -> chain features implementable; (a) partial via CNAME chains.
- CookieGraph (Munir, ACM CCS 2023, arXiv 2208.12370): first-party tracking cookies (cookie set in 1P context by 3P script, e.g., _ga/_fbp). Graph features, decision tree. 90.2% acc / 90.1% P / 92.1% R (beats WebGraph 71.7% P on this task, CookieBlock +17%). Code: github.com/cookiegraph/CookieGraph (OpenWPM patch + ML; license unconfirmed). (c): cookies API + content-script document.cookie hook give the needed script->cookie attribution (stack traces). Action = strip/limit cookie, not block.
- FP-Inspector (Iqbal, IEEE S&P 2021, arXiv 2008.04480): fingerprinting scripts; static (AST) + dynamic (API traces) features, random forest/ensemble. Combined 99.9% acc / 93.1% P / 93.8% R; finds 26% more than heuristics; targeted API restriction cuts breakage 2x. Weak to obfuscation of static part; WASM obfuscation collapsed precision (arXiv 2508.21219). (c): content-script/main-world instrumentation of canvas/WebGL/audio/navigator APIs -> dynamic features; action = block script or noise API.
- Not.js (arXiv 2405.18385, 2024): function-level tracking inside mixed scripts via call-stack graphs; 94% P / 98% R on top 10K; generates surrogate scripts. No code link seen. (c) only via main-world JS instrumentation + request replacement; heavy.
- PURL (Munir, USENIX Sec 2024, arXiv 2308.03417): link-decoration (query/fragment params) sanitization; cross-layer graph, RF. 98.7% acc / 98.6% P / 98.9% R; breakage 8x lower than prior sanitizers. Reproduced independently (SoK 2026). (c): strip params with DNR `redirect.transform.queryTransform.removeParams` (static list of param names) -> very DNR-friendly; (b) plain-HTTP only.
- TrackerSift (Amjad, IMC 2021, arXiv 2108.13923; github hadiamjad/TrackerSift): not a classifier; log-ratio rule (tracking/functional requests; <-2 functional, >2 tracking) applied at domain->hostname->script->method. Mixed: 17% domains, 48% hostnames, 6% scripts, 9% methods; 98% requests attributable by method level. Key for "don't block mixed hosts": needs per-request labels (use list verdicts) + initiators from (c).
- Duumviri (He, Zhao, Lie, NDSS 2025, arXiv 2402.08031; github dlgroupuoft/Duumviri-NDSS25): tracker detector + breakage detector using differential page traces (block request, compare). Matches EasyPrivacy replication with less breakage; first mixed-tracker detector (74.2% lower-bound acc); 10% of cases revealed list-caused breakage; 363 s per resource (offline only). Reproduced by SoK. Fits as offline "breakage oracle" run in headless Chrome, or as the design of our own demotion signal.
- AdFlush (Lee, WWW 2024; github SKKU-SecLab/AdFlush; Zenodo 10673857): 27 URL/JS/HTML features, GBM -> ONNX in extension (WASM). F1 0.98 on 10K sites; found 642 URLs/108 domains missed by lists; F1>0.97 over 6 months without retraining; 56% less CPU, 80% less memory than AdGraph. Reproduced (acc 0.9865). Best existing template for (c); but it still needs HTML/JS content features, so extension must read content; URL-only subset is cheap.
- Response-header classifier (Rieder, arXiv 2402.01240): binarized response headers, 10 models, good on Chrome/Firefox, poor on Brave; code release not seen. (c) has response headers read-only -> cheap features (set-cookie, cache-control, content-type, server, p3p/ nel/ report-to/ timing-allow-origin).
- WtaGraph / AST-GNN / AST-Trans (GNN, 2021-2025): deep graph/AST models, ~98% acc; heavier than GBM; skip on-device.
- Privacy Badger (EFF; GPLv3 (mem)): heuristic learning; third-party host seen tracking (receives cookie w/ high entropy, supercookie, fingerprinting API, beacon, 1P cookie sharing) on >=3 distinct first-party sites -> block; low-entropy cookies allowed; yellowlist for breakage. Since 2020 local learning is replaced by remote "Badger Sett" crawls (EFF 2020 post) because local learning is itself a fingerprint. Algorithm is a 3-site threshold counter: trivial to implement in (c); fits "personal learner" if state is never exported.
- DuckDuckGo Tracker Radar: crawl-derived metadata (prevalence, #sites, cookie prevalence/ttl, fingerprinting score 0-3, categories, owner, CNAMEs, default action "block"/"ignore"). Method: Tracker Radar Collector (Apache-2.0 per DDG) + automated analysis; DATA license CC BY-NC-SA 4.0 (verified on repo LICENSE; fine for one person's non-commercial use, NOT redistributable under other licenses). Gives per-domain features (fingerprinting score, prevalence) and labels. 
- CNAME cloaking: Dimova, PETS 2021 (arXiv 2102.09301; 13 CNAME trackers, HTTP Archive 5.6M pages; some leak session cookies); Dao/Mazel/Fukuda, IEEE TNSM 2021 (arXiv 2009.14330): classifier F1 0.79 (sites) / 0.885 (requests), no live DNS needed. Practical: resolve CNAME chain, match any hop against tracker lists (uBO/NextDNS/AdGuard CNAME-uncloaking lists). Vantage (a) is the ideal place: chain visible to all apps; Chrome MV3 cannot see DNS at all. Zero ML needed for the 90% case.
- DNS-only tracker detection: SoK 2026 (arXiv 2605.02982, IEEE S&P 2026; 59 primary studies) finds DNS/network-level detectors are largely unaddressed in the literature. Closest: NoMoAds/NoMoATS (PETS 2018; decision trees on packet header/payload, F 97.8%, finds >1/3 ads missed by EasyList; uses TCP/IP-level features for pinned traffic), Hide and Seek (EuroS&P 2022: word2vec on DNS query sequences from the same client), web-domain classification via lexical+co-occurrence graph semi-supervised learning (ScienceDirect 2021), passive-DNS malicious-domain GNNs (Dom-BERT PAM 2024, PDNS-Net benchmark). No paper found that does "tracker vs not" from DNS/SNI only with published precision; this is a research gap but a feasible design: lexical + CNAME + co-occurrence/timing + process-name features over (a)+(b), labels from lists/Tracker Radar.
- ML filter-list generation: AutoFR (Le, USENIX Sec 2023; ACM TOPS Dec 2024, doi 10.1145/3703836; UCI-Networking-Group/AutoFR): RL/bandit rule generation vs visual breakage, blocks 86% of ads vs EasyList 87%, minutes per site; journal adds cross-site generalization (rule popularity, site similarity). Offline, needs a rendering crawler. AdFlush above. SoK reproducibility: Duumviri, PURL, AdFlush reproduce cleanly; most others lack artifacts.
- Malware/DNS: Blocklist-Forecast (RAID 2024): heterogeneous infra graph + GNN seeded by blocklists, 4.7 new malicious domains per seed at FPR 0.001-0.059 (paper states both; check). MANTIS (arXiv 2502.09788): zero-day malicious domains via low-reputation hosting. Both need passive-DNS/WHOIS/ASN data at scale; for one Mac, reduce to ASN/hosting-neighborhood features from our own (a) logs + free ASN/BGP data.
- DGA: char n-gram/entropy models are strong on random DGAs and weak on dictionary DGAs (F1 0.58, MCC 0.18, "Down to earth", RAID 2024); drift cripples classifiers over years (DRIFT, arXiv 2605.10436); Tranco negatives overstate precision. Cheap, high value for (a): NXDOMAIN bursts + lexical score + domain age. 
- NRD: DarkDNS (IMC 2024): half of NRDs seen in 45 min via CT-style rapid updates; blocklists flag 94% of transient malicious domains only after deletion. CAIDA 2025 (arXiv 2502.09549): maliciously registered phishing domains are detected at a median of 16.3 days vs 86 days for compromised sites, i.e. a long window between registration and listing -> large lead-time headroom. HaGeZi NRD lists (7-35 d windows; entropy NRD/DGA) are the practical feed.
- Phishing/typosquat/homoglyph: dnstwist (Apache-2.0) permutation engine; Unicode confusables skeleton (NFKD then confusables.txt, per PhishMatch arXiv 2112.02226), edit distance vs a local "protected brand" list (Tranco top-N + user's own banks/mail). Pure rules, no ML. Fits (a)+(c).

## Label sources
| Source | Gives | License | Notes |
| EasyList/EasyPrivacy git (easylist/easylist) | URL/domain rules, add/remove history | GPLv3+ or CC BY-SA 3.0+ dual (uBO license wiki) | removals/exceptions = breakage negatives |
| HaGeZi dns-blocklists (+git) | DNS block tiers: pro, ultimate, TIF, multi | GPL-3.0 | tiers = confidence prior; history gives add dates |
| HaGeZi nrd (7-35 d windows, entropy NRD/DGA; base data Stamus Labs) | NRD/DGA candidates | GPL-3.0 | Stamus lag can be days |
| AdGuard filters (AdguardFilters; Filters Registry) | ad/tracker/DNS | GPL-3.0 (filters), LGPL-3.0 (registry) | git history, exceptions |
| URLhaus / ThreatFox (abuse.ch) | malware URL/IOC | historically CC0; terms changed 2025-11-04 (non-commercial limits, per third-party reports) -> read abuse.ch terms | fine for personal use |
| Phishing Army | phishing domains | CC BY-NC 4.0 | non-commercial only |
| Tranco (tranco-list.eu) | benign popularity prior, stable-ID lists | list license not stated on page; inputs include CC BY-NC (Radar), CC BY-SA (CrUX) | cite list ID; use as benign anchor, with caveat Tranco-negatives inflate precision |
| DDG Tracker Radar | per-domain behavior metadata | CC BY-NC-SA 4.0 (code Apache-2.0) | non-commercial OK |
| Disconnect (services.json, entities.json) | categories + owner entities | lists GPLv3; entities.json license not verified | entity = group domains by owner (graph feature) |
| Certificate Transparency (crt.sh, CT logs) | first-seen cert time = domain age proxy | public logs; no per-record license | not searched/verified; first cert != first registration |
| Own telemetry | breakage/undo clicks, (a)(b)(c) logs | yours | the only label of "did blocking hurt me" |

## Backtest "lead time"
1. Snapshot each list at monthly commits D0..Dn via git log/ archive (record file as-of date, normalize to eTLD+1 / hostname, dedupe).
2. Train at D with positives = list(D) ∩ domains with features observed before D; negatives = Tranco stable top + domains explicitly un-blocklisted/exception-ruled in history (removals).
3. Test set = domains first appearing in list in (D, D+90d] and not in list(D). Score them with features as of D (point-in-time, no future data; CT first-seen/NRD data timestamped).
4. Lead time per domain = list_add_date - first date model score >= tau (when features become available, e.g., first appearance in your own DNS log). Report recall@FPR on never-listed controls, median/p10 lead days, and share flagged before listing.
5. FPR control: sample of benign domains actually seen in your own logs in test window; manually adjudicate a sample of "false positives" (unlisted != benign; SoK warns lists as labels are circular).
6. Time-split only (never random), group by owner/entity & registrable domain, rerun across several D to show drift; compare with trivial baselines (list-union, NRD<14d, entity-sibling rule).

## Deployment safety pattern
- Tiers by score/evidence: T0 shadow (log only, no effect); T1 strip cookies/query params (DNR modifyHeaders, queryTransform) or lower-priority `allow` for 1st-party-looking resources; T2 block third-party subresources only (never main_frame, never user-initiated nav); T3 DNS sinkhole (a) only with corroboration from >=2 independent signals (list hit + model, or model + CNAME to known tracker).
- Promotion: shadow N days with <X predicted-blocks per user-day and zero breakage signals; auto-promote shadow->T1->T2 on schedule.
- Breakage signals: user reload within 5 s of a block, user toggles pause/allow, content-script detects empty containers/JS errors/failed fetches that coincide with a blocked request, missing main-resource subresource errors (net::ERR_BLOCKED_BY_CLIENT counts), page load abort. TrackerSift-style mixed detection: if a host also serves requests that appear functional (e.g., resource types script/xhr first-party-critical, or same-path CDN) demote to T1.
- Auto-demotion: any signal => rule to session-allow immediately; 2 independent signals in 7 d => demote a tier and blacklist the rule's feature cluster from retraining as positive; maintain explicit never-block allowlist (bank, OS update, auth, payment hosts, CDNs mixed).
- DNR capacity: keep rules domain-based (`requestDomains`/urlFilter), regex budget reserved (~1000), prefer dynamic rules for learned items; version & atomic swap rule sets; instant kill switch.

## Practical on-device ML (mostly mem/design)
- Features: char 1-4gram hashes, length/entropy/digit ratio, label count, TLD, token dictionary hits, CNAME depth, ASN/hosting, domain age (CT/NRD), TTL, prevalence across sites, resource-type mix, third-party/initiator features, response-header flags, cookie-set flags.
- Models: logistic regression on hashed n-grams (2^16-2^18 weights, <=1 MB int8, <0.1 ms) vs LightGBM/XGBoost 100-300 trees depth 4-6 (50-500 KB; export to JS: custom tree-walk from model JSON, `m2cgen`, or `onnx`/ONNX-Web (AdFlush shipped GBM->ONNX/WASM in an offscreen document, 27 features)). Expect sub-millisecond per call for pure-JS tree walk; model weights fit in a service worker; compute features lazily and cache by hostname. Keep training in Python (scikit-learn/LightGBM), calibrate (isotonic) so thresholds map to tiers.
- Don't ship unaudited: score only new unknown hosts; known list hits bypass model.

## Ranking, Dec 1 2026 (superseded by the Dec 4 ranking above)
1. CNAME uncloaking + list matching in (a) (high feasibility, proven gap; uBO needs Firefox DNS API). 
2. PURL-style link decoration param stripping via DNR (c).
3. NRD/DGA/typosquat scoring + HaGeZi NRD at (a) (lead time headroom, tiny model).
4. Domain-level GBM over lexical+infrastructure+behaviour features trained on list history; shadow mode ((a)+(b)+(c) features).
5. Privacy Badger-style 3-site counter + CookieGraph-lite (1P cookie set by 3P script) in (c).
6. AdFlush-style request GBM in (c) for unlisted URLs.
7. TrackerSift ratio at host/path level + Duumviri-style breakage oracle (offline crawl).
8. FP-Inspector-lite API hooks; Khaleesi chain features; Blocklist-Forecast graph on hosting neighborhoods.
9. Skip: AdGraph/WebGraph/PageGraph live, GNN/AST deep models, Not.js.
