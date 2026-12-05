# ADR · Local learning of residual ad slots

**Dec 5, 2026 · accepted for shadow collection and controlled lab trials; automatic enforcement held.**

## Decision

Learn 14 bounded DOM/label/resource/geometry bits offline on public, rendered pages. Compare regularized logistic models against a transparent structural baseline; do not use host/class identity or list membership as model inputs. Hold out entire registrable domains, including a separate development split. The lab emits exact-host candidate anchors only where the selector grammar is narrow; candidates with rotating classes and no stable anchor can still be discovered, but remain shadow. Production performs no model loading, OCR, extra DOM scan or startup work. A future qualified feed supplies at most 16 scoped rules/site to the established cosmetic engine, only after its owner wires current-node validation, all existing exceptions and immediate restore/undo.

## Why not a CNN in Chrome?

[Percival (USENIX ATC 2020)](https://www.usenix.org/conference/atc20/presentation/din) reported 96.76% agreement with EasyList labels, but 4.55% Chromium / 19.07% Brave rendering overhead. [Ad Highlighter / Storey et al.](https://arxiv.org/abs/1705.08568) shows that disclosure recognition is useful but incomplete (three false positives and four false negatives among 453 inspected frames). [AdGraph (S&P 2020)](https://arxiv.org/abs/1805.09155) and [WebGraph (USENIX Security 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/siby) motivate corroborating structural/behavioral evidence; instrumented request graphs are not a cheap cosmetic-element classifier. [AdFlush (WWW 2024)](https://doi.org/10.1145/3589334.3645698) demonstrates useful small feature sets, but its measured per-request extraction/inference is unsuitable for this budget. [Tramèr et al. (CCS 2019)](https://doi.org/10.1145/3319535.3354222) caution that perceptual blocking is both adversarially fragile and a security surface. Prefer bounded signal fusion and abstention. Optional macOS [Vision text recognition](https://developer.apple.com/documentation/vision/recognizing-text-in-images?changes=lates_7) adds a pixel-only disclosure bit from up to 12 bounded asset crops per page, offline only; it never labels or authorizes a hide.

## Safety and lifecycle

Weak labels train; unknowns are never negatives. Exact disclosures include split Unicode letters, CSS generated text, SVG text and image metadata; dimensions, third-party frames and lone labels cannot authorize a hide. Protect main/actual article content, navigation, forms, sign-in, checkout, dialogs, video, unknown frames, focused elements, oversized/unknown components and access prompts. A separate bounded live check requires independent paid evidence; no hiding solely on model score, and no unconditional learned CSS. Lab removals use standard reversible display styling and measure actual reclaimed space; do not alter page APIs or misrepresent page-visible state. The page can observe layout changes, so undetectability is not guaranteed. T0 first; independent human-reviewed holdout (≥59/59 distinct guarded Standard residuals unmatched by the measured native EasyList reference over ≥3 sites, no unknown/false positive), ≥7 full days of verified all-match/collapse evidence, existing pause/OFF/undo gate, demotion on breakage. No production adapter in this round. No new schedule, private page data, external weights, OCR API or LLM labels; source/license notices are in THIRD_PARTY_NOTICES.md.

## Qualification

Pending first public corpus and interleaved functional/cost qualification. No model-enforced production rules.
