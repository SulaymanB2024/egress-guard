# Design

One look for every surface: the popup, the extension's full pages, the web dashboard and the Mac dashboard.
[`tokens.css`](tokens.css) is the source of truth for values. Change it there, then run
`node scripts/copy-design-tokens.mjs` to update the stylesheets that carry it. `tests/browser/ui-tokens.test.cjs` and
`tests/test_web_design.py` fail if a copy drifts.

## The look

- White ground, one softly shadowed card, large plain type, one blue (`--accent`), real company logos.
- State colours (protected, reduced, unprotected, threat) always come with a word, never alone.
- At most one insect drawing on a view, in a picture slot (`WebBugs.figure`): a fly by default, a wasp for danger, a
  mosquito for a link tracker. No text art in headings, frames, charts or backgrounds.
- Decision pages (`warning`, `refused`, `unwrap`) share one card: words and buttons on the left, picture on the right,
  the list name and full address in a quiet line underneath.

## Rules

1. **One answer first.** The largest type on a view is used once, and it is the answer.
2. **Space before lines.** Lines separate rows of a repeating list or a fixed region. No box inside a box.
3. **Safe is easy.** At most one filled button per view, and it is the safe action.
4. **Plain words.** Write for someone who is not technical. "Trackers" and "cookie prompts", not "rulesets" or "DNR".
5. **Reversible.** Anything that loosens protection shows when it expires or how to undo it.

## Numbers, names and layout

- Spacing uses the `--s1` to `--s8` scale. Type uses the five sizes in `tokens.css`.
- Counts are exact below 10,000 and compact with one decimal from there.
- Hostnames truncate in the middle, by whole labels, and keep the registrable domain. The full value is in `title`.
  Headlines, sentences and warning-page addresses wrap instead.
- Pages work at 390 and 1440 px, in light and dark.

## Accessibility

- Text has 4.5:1 contrast; control boundaries and meaningful graphics have 3:1. Both schemes are tested.
- Every interactive element has a visible focus ring. Targets are at least 28 × 28 px, 44 × 44 on touch.
- Tabs follow the ARIA tabs pattern with arrow keys. Esc closes a confirmation. The safe button has initial focus on
  decision pages.
