# Local learned ad slots (shadow)

This lane learns **element-level** evidence rather than a new list of ad hostnames. No training or inference runs in the normal browser. Every public-page observation, image, fitted weight, review, and learned selector stays in the Mac's local application data. No credentials, private browsing profile, click-throughs, cloud APIs, imported weights or LLM labels. The captured EasyList snapshot is a weak label, not ground truth; unmatched cards are unknown, not organic.

## Collect and fit

Use the team headless slot from `~/Projects/egress-guard/work/20261204-codex-research-team/claims.md`. Check free disk first; the runner checks the 5 GB floor before each visit. Build Standard from the same source/list snapshot as the comparison. Run in the repository root:

```sh
LOCAL="$HOME/Library/Application Support/egress-guard/learn/adlearn"
mkdir -p "$LOCAL"; chmod 700 "$LOCAL"
node lab/adlearn.mjs --extension /path/to/frozen/chrome --out "$LOCAL/collect" --sites 5,7,9,14,17,23,31,34,36,51,52,53,54,55,59,60
uv run --project learn/ads --offline python learn/ads/train.py \
  --data "$LOCAL/collect/dataset.jsonl" --out "$LOCAL/model"
```

`--sites all` processes the fixed `lab/data/real-sites.json` public sample; the default is a small mixed-site subset. Collection is sequential, resumable by repeating the same command, and does not retry refusals or attempt to evade access prompts. `pages.json` records successful, failed and truncated observations; `dataset.jsonl` contains bounded feature bits, coarse geometry, exact public site, provenance and restricted selector tokens. Screenshots and the frozen source are local only. The feature probe handles bounded open-root discovery, exact multilingual/split Unicode labels, literal CSS generated text, readable SVG text and image alt/ARIA labels, specialized ad resource/click endpoints, slot markers, sizes, and repeated cards. Optional local Vision OCR on at most 12 small rendered asset crops per page handles some pixel-only disclosures. Without it, pixel-only disclosures, inaccessible frames, closed shadow DOM (open roots are shadow discovery only), unsupported list programs and large/truncated layouts remain unknown. Neither text nor resource URLs are saved as features.

On macOS, optionally compile `swiftc -O learn/ads/ocr.swift -o "$LOCAL/ocr"`, run `"$LOCAL/ocr" --self-test`, and pass `--ocr "$LOCAL/ocr"` to both collection and trial. Apple Vision processes pixels on-device; only the exact-disclosure bit/confidence/timing is returned and the static authorization gate is unchanged. OCR results never become labels. OCR is opt-in: first real sample yielded no incremental exact hits, and timeouts were material. The dependency-free uv environment compares three regularized logistic fits with a conservative transparent baseline. Split by registrable site into train/dev/test; the held-out test never picks model or threshold. `evaluation.json` separates weak-label agreement, unknown predictions, guarded results, and independent human review. Scores are rankings, not calibrated probabilities.

## Guarded local trial and review

Use fresh held-out/public sites, not the owner's browser. A trial runs in disposable Standard, inventories remaining visible ad-like units and marked gap-like boxes, scores them, and temporarily collapses only independently corroborated, protected-surface-safe candidates (including exact-label empty reservations and a dedicated marked first-party paid card) using ordinary reversible CSS. It measures target footprint, reclaimed layout, independent content controls and undo. No product hide, site access override, page-world spoofing, or anti-detection guarantee.

```sh
node lab/adlearn.mjs --phase trial --extension /path/to/frozen/chrome \
  --model "$LOCAL/model/model.json" --out "$LOCAL/trial" --sites <comma-separated indices>
```

Collection and trial guarded-candidate crops are under `shots/<snapshot>-<candidate>.jpg`. A **human** may inspect them locally and write one explicit JSON line per candidate in a separate `reviews.jsonl` (never auto-create these labels):

```json
{"id":"<snapshot>:<candidate>","source":"human-reviewed-render","label":"ad"}
```

Other allowed labels are `content` and `uncertain`; no review is also unknown. Use `uv run --project learn/ads --offline python learn/ads/review.py --data "$LOCAL/trial/dataset.jsonl" --evaluation "$LOCAL/model/evaluation.json" --heldout-only --out "$LOCAL/review-queue.tsv"` to list local crops without assigning labels. `train.py --observations TRIAL_DATA --reviews FILE` evaluates the frozen fit on fresh observations only from reserved/unseen domains; training/development domains never contribute to the human qualification. Original weak test metrics remain separate. The reviewer must label the exact observed crop/page, not guess from feature bits. If a stock/Standard pair is refused, blocked, incomplete, or serves different ads, report it rather than treating it as zero. Count residual Standard ads/candidates separately from EasyList-reference unmatched candidates; neither reference matching nor visual availability proves all paid ads or all filter lists were covered.

## Shadow and promotion

```sh
FEEDS="$HOME/Library/Application Support/egress-guard/learn/feeds"
uv run --project learn/ads --offline python learn/ads/policy.py publish \
  --data "$LOCAL/collect/dataset.jsonl" --observations "$LOCAL/trial/dataset.jsonl" \
  --out "$FEEDS"
# after an actual content-loss event (exact site or rule ID):
uv run --project learn/ads --offline python learn/ads/policy.py feedback \
  --out "$FEEDS" --action breakage --host www.example.com
```

`learned-cosmetic-T0.json` holds candidate observations, including discoveries with no safe selector. `adlearn-state.json` is a local clock and feedback ledger. `learned-cosmetic-T1.json` is a separate exact-host feed, empty unless *all* gates pass. Add repeated trial observations with `--observations` and their explicit human reviews with `--reviews`. At least 59/59 distinct, human-reviewed guarded holdout positives remaining in Standard and unmatched by the measured native EasyList reference across at least three held-out sites, seven full days at T0 with no gaps in observed days, every selector match reviewed with measured reclaimed layout, no content loss or feedback, and a qualified consumer are required. An empty or stale feed fails closed. OFF suppresses all learned rules; breakage withdraws site/rule before restarting its clock; repeat breakage/undo/allow permanently suppresses it. No higher tier for cosmetics.

**Integration boundary:** ads2 agreed that future qualified exact-site selectors can use the existing cosmetic compiler/engine, but no new runtime hook is authorized this round. The CLI therefore intentionally publishes an empty T1, even if the data eventually qualify. `ad-model-feed.js` provides the exact-host, qualification/TTL/learning/cosmetic/pause/allow gate; `ad-model-dom.js` provides a bounded per-match live content/evidence check (including revalidation after mutation). A future owner must integrate those checks with exceptions, silent reversible CSS and immediate undo before switching on the consumer. Do not feed T0 or convert qualified selectors to generic or unconditional CSS. Nothing schedules itself; run through the existing learning/measurement owner when approved.

Tests: `node --test tests/browser/ad-model.test.cjs`, `uv run --project learn/ads --offline python learn/ads/test_policy.py`, and (in the reserved headless slot) `node tests/browser/adlearn-native.mjs`.
