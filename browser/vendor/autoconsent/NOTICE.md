# DuckDuckGo autoconsent 18.6.0 (vendored, unmodified)

These four files are copied unmodified from the npm package `@duckduckgo/autoconsent` version 18.6.0,
Copyright DuckDuckGo, Inc. and contributors, licensed under the Mozilla Public License 2.0 (`LICENSE` in this folder,
https://mozilla.org/MPL/2.0/). The rest of the extension is MIT; the MPL applies to these files only.

- Source Code Form: https://registry.npmjs.org/@duckduckgo/autoconsent/-/autoconsent-18.6.0.tgz
  (integrity `sha512-sF7k8cq++gV/oWOjt/X1Exqp9hyazOpwneDQUHUwd534ZRp0Izrqf33c+8jIRgo89YnT2jfUAQNLFASd7HHLaA==`,
  published 2026-11-17 with SLSA provenance) and the matching tag of https://github.com/duckduckgo/autoconsent.

| File | From the package | SHA-256 |
| --- | --- | --- |
| `content.bundle.js` | `dist/addon-mv3/content.bundle.js` | `64b0d8c1df626d141fcc4b0dad1cc1f0080149add63783f6e6742b2cd0786e46` |
| `compact-rules.json` | `dist/addon-mv3/compact-rules.json` | `cb9de78a6e067c9d8531032c59c8e126ed04ef9ea5925abff4c5a613d9d93598` |
| `autoconsent.cjs.js` | `dist/autoconsent.cjs.js` | `20241332c4e7877e3e7848aa2d647a94df9fd965751fbd57ef333fe7bc466e61` |
| `LICENSE` | `LICENSE` | `fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85` |

How the extension uses them: `content.bundle.js` runs in every frame and finds consent prompts; the worker
(`background-chrome.js`, consent section) answers it with the filtered rules and `autoAction: "optOut"`, runs its page
snippets (`evalSnippets` from `autoconsent.cjs.js`) and never asks it to opt in. `heuristicMode` is `"reject"`, never the
`tier1`/`tier2` modes that click acknowledge or accept buttons. `consent-guard.js` and `core/consent-verify.js` are this
project's own code: a veto on scripted accept clicks inside consent prompts, and a read-back of the choice each site
actually stored.

Update by downloading a reviewed release at least two weeks old, checking the registry integrity, replacing these
files unmodified, and updating this table.
