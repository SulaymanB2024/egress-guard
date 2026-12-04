# Roadmap and lanes

Owner direction, December 3, 2026: Egress Guard is a **tracker and ad blocker**. Make it the best at that, measured by
an evaluation lab that is itself the best fingerprinter we can build (an evolution of CreepJS). Make it something people
would actually install and use: excellent UI and UX, an install that just works, and an efficient, well-designed
codebase. Malware and phishing work is paused; existing threat lists stay on, but nothing new is built there.
Claude sessions and a Codex session work in parallel, so every file has one owner.

## Principles every lane follows

- **Measured, not claimed.** A protection change ships with a before/after from `scripts/evaluate-privacy.py`
  (see [privacy-evaluation.md](privacy-evaluation.md)). The lab's score card is the product's scoreboard.
- **Fast by construction.** Learning and analysis run offline; enforcement is lists and declarativeNetRequest rules.
  Budgets: proxy decision p99 at most 1 ms; no page-load regression in the real-Chrome suite; companion regex budget
  stays under 1000.
- **Deep modules, small interfaces** (Ousterhout, *A Philosophy of Software Design*): hide decisions inside modules,
  define errors out of existence, avoid pass-through layers and god files. Refactor in small, behaviour-preserving
  steps with tests first (Fowler, *Refactoring*). Delete code that no longer earns its place.
- **Design from the user's side.** One design system ([design/DESIGN.md](design/DESIGN.md), `design/tokens.css`) for
  every surface; plain words; state shown by form as well as number; phone and desktop checked.
- **Private by default.** Everything stays on the device; no telemetry leaves it.

## Lanes and file ownership

| Lane | Owner | Owns (one writer per file) |
| --- | --- | --- |
| Evaluation runner and protocol rules | Codex | `src/egress_guard/evaluations.py`, `evaluation_status.py`, `scripts/evaluate-privacy.py`, `browser/core/tracking-protocols.js`, `browser/page-gpc.js`, protocol and GPC tests |
| Mac control center and Python core | Codex | `macos/`, `src/egress_guard/` (except the evaluation files above when the lab registers a profile), `scripts/install-macos.sh` |
| Evaluation lab: fingerprint and tracking suites | Claude, "Fingerprinting and tracking eval lab" | `tests/browser/fingerprint-*.mjs`, new tracking-suite and re-identification files under `tests/lab/`, the score card and history; registers profiles through a small change to `evaluations.py` named in its PR |
| Companion product: UX, onboarding, design system, architecture | Claude, "Product quality" | `browser/popup.*`, `browser/privacy.*`, onboarding pages, `browser/ui.css`, `docs/design/`, decomposition of `browser/background-chrome.js` into deep modules, `README.md` |
| Learning system | nightly job; Claude learning sessions on request | `learn/` |

Changing a file owned by another lane: ask that lane first (Claude sessions by session message; Codex via
[BOARD Open handoffs](../../claude-managed/BOARD.md)), or open a PR that touches only that file and names the owner.

## Now (in order)

1. **Evaluation lab v1.** CreepJS-grade fingerprint profile (surfaces, lie detection, stability, cited entropy), the
   tracking-technique suite (cookies and partitioning, storage supercookies, bounce tracking, link decoration, CNAME
   cloaking, pixels and beacons, first-party proxies, cookie syncing), re-identification scoring across sites and
   sessions, score cards per configuration, regression history per commit.
2. **Install-worthy product.** One-command install that leaves the user protected and knowing it; first-run
   onboarding in the companion; popup that answers "am I protected, what was stopped, what is being learned" in one
   glance; the Mac control center on the same design system.
3. **Close the lab's top gaps** in ranked order, each shipped with its before/after score card.
4. **Lean codebase.** Split `background-chrome.js` (2,000+ lines) along its real seams (policy sync, request
   observation and learning, consent, links, messaging), remove dead paths, keep the test suites green and fast.

## Working agreement

Branch or worktree per task, PR to `main` with `[skip ci]`, merge when the relevant local tests and the real-Chrome
suite pass (GitHub Actions are not a gate). Record shipped work in one line on the board and in the live record
(`~/Projects/egress-guard/WORK.md`). Live companion deploys follow the route in the companion docs, and the owner
reloads the extension.
