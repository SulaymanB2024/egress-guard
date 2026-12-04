# Principles we build the companion by

Short on purpose. Each principle names its source, what it means here, and how we check it. The visual rules live in
[DESIGN.md](DESIGN.md); this page covers the product and the code behind it.

## Product and interface

| Principle | Source | What it means here | Check |
| --- | --- | --- | --- |
| Show the state of the system | Nielsen, *10 Usability Heuristics* (#1, visibility of system status), nngroup.com/articles/ten-usability-heuristics | The first thing in the popup says whether this site is protected, with a dot and a word, and the welcome page says protection is on only after Chrome reports the block lists enabled. | The status line reads from Chrome's applied rules, never from a saved preference alone. |
| Speak the user's language | Nielsen #2 (match between system and the real world) | "Trackers", "ads", "cookie prompts", "email links". Not "requests", "rulesets", "DNR", "endpoints", "T1". Technical names stay in Settings and docs. | No main-view string contains a term from the internal glossary (`requests`, `rule`, `policy`, `ruleset`, `shadow`). |
| Don't make me think | Krug, *Don't Make Me Think, Revisited* (2014), ch. 1–3 | One question per view, answered by its largest element. People scan, so the answer is a number and a short noun phrase, not a sentence to read. | Largest type on a view is used once (DESIGN.md principle 1). |
| Omit needless words | Krug, ch. 5 ("get rid of half the words on each page, then get rid of half of what's left") | Explanations move behind a disclosure or into docs. A sentence on a main view must change a decision. | A main-view paragraph is one line at 360 px, or it is a disclosure. |
| Recognition rather than recall | Nielsen #6 | The reason something was stopped sits next to it ("Tracker · follows you across sites"), so nobody has to remember what a list name means. | Every blocked row carries its reason in plain words. |
| Easy to undo | Nielsen #3 (user control and freedom) | Pause, Allow and Undo are one click and say how long they last; a learned decision can be allowed back for good. | Every action that loosens protection shows its expiry or its undo. |
| Safe defaults, few choices | Thaler and Sunstein, *Nudge* (2008), ch. 5 (defaults); Cavoukian, *Privacy by Design* (2009), principle 2 (privacy as the default) | Everything protective is on at install. The welcome page offers only the three choices people actually make (how strict, cookie prompts, learning) and each starts at the safe answer. | A fresh install with no choices made is fully protected. |
| Hierarchy by de-emphasis | Wathan and Schoger, *Refactoring UI* (2018), "Hierarchy is everything", "Emphasize by de-emphasizing", "Labels are a last resort", "Use fewer borders" | Secondary facts are muted caption text, not boxes. Values carry their own label ("3 trackers"), not "Trackers: 3". | Greyscale render loses only state (DESIGN.md principle 2). |
| Empty and error states are designed | *Refactoring UI*, "Don't overlook empty states"; Nielsen #9 | Every list says what will appear and when. A failure says what failed and the one thing to do. | Each panel has an empty state in its tests. |

## Code

| Principle | Source | What it means here | Check |
| --- | --- | --- | --- |
| Deep modules | Ousterhout, *A Philosophy of Software Design*, 2nd ed. (2021), ch. 4 | A worker module hides a whole concern (consent, learning, link handling) behind a few functions. The service worker file wires modules together; it does not reach into their state. | Each `browser/worker/*.js` module exports one `create(...)` and a handful of methods. |
| Information hiding, no leakage | Ousterhout ch. 5 | A storage key, a rule-id range or a timer belongs to exactly one module. Two modules that both need to know a format means the boundary is wrong. | `grep` finds each storage key and rule-id base in one module only. |
| Different layer, different abstraction | Ousterhout ch. 7 | No pass-through functions that only forward arguments. The message handler validates and delegates; it does not re-implement. | Review: a function that only calls another with the same arguments is removed. |
| Pull complexity downward | Ousterhout ch. 8 | Modules take sensible defaults and handle their own retries and bounds, so callers stay simple. | Callers pass no tuning constants. |
| Define errors out of existence | Ousterhout ch. 10 | Prefer APIs where the bad case cannot happen (idempotent reconcile, clamped counts, missing data read as empty) over error branches the caller must remember. | New code adds no `try { } catch { }` that only swallows. |
| Small, behaviour-preserving steps | Fowler, *Refactoring*, 2nd ed. (2018), ch. 1–2, and "Move Function", "Extract Class", "Encapsulate Variable" | The worker split moves code without changing it, one seam at a time, with the full unit and real-Chrome suites green between steps. | Same test counts and results before and after; behaviour changes go in separate commits. |
| Smells are prompts, not rules | Fowler ch. 3 ("Long Function", "Large Class", "Global Data", "Divergent Change", "Shotgun Surgery") | A 2,000-line worker with shared mutable state is the Large Class and Global Data smells together. One change touching five sections is Shotgun Surgery. | Worker modules stay under about 500 lines. |
| Measure, don't guess | Fowler ch. 2 ("Refactoring and performance"); Chrome, "The extension service worker lifecycle", developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle | The worker can stop at any moment and restarts on every event, so its start time is paid again and again. Start time, heap and suite time are measured before and after any structural change. | `tests/browser/worker-metrics.mjs` numbers in the PR. |
| Comments say why | Ousterhout ch. 12–13 | Comments explain the decision and its constraint (a Chrome limit, a privacy rule), not what the next line does. | Review. |

Applying these is judgment, not a checklist: when a principle and the user's experience disagree, the experience wins
and the reason goes in the PR.
