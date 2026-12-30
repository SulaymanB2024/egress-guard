# Releasing

## 1. Test

```sh
PYTHONPATH=src:tests:. python -m unittest discover -s tests   # in the environment from requirements/
node --test tests/browser/*.test.{cjs,mjs}
node --test lab/test/*.test.mjs
node scripts/update-psl.mjs --check
```

The browser unit tests run against a model of Chrome's APIs. Before a release, also run the built extension in a real Chrome (145 or newer) with the scripts in [tests/browser/native](../tests/browser/native/README.md). They use throwaway profiles and loopback pages.

## 2. Build the extension

```sh
egress-guard refresh
node scripts/build-browser.mjs --redistributable --require-fresh \
  --allow-parameter-quarantine analytics_trace_id --out /absolute/build
```

`analytics_trace_id` is the one parameter name whose upstream exception cannot be represented safely, so it is preserved everywhere. The acknowledgment covers that name only: a missing source, a disabled parameter policy or a newly quarantined name still stops the build. See [parameters](parameters.md).

## 3. Audit the built artifact

```sh
python -B scripts/audit-browser-regex.py /absolute/build/chrome
node scripts/benchmark-browser-protocols.mjs --artifact /absolute/build/chrome \
  --baseline tests/browser/fixtures/protocol-benchmark/baseline.json --out /absolute/new/comparison.json
```

The regex audit needs `google-re2==1.1.20251105`. It checks every packaged rule, including disabled rulesets, against Chrome's 2 KiB compiled-regex budget. Exit `0` means every regex passed, `1` means a rejection and `2` means the result is incomplete. The benchmark compares against a frozen set of tracking requests and refuses a different corpus.

## 4. Package

| Target | Command |
| --- | --- |
| Zip for the README's install steps | `node scripts/package-companion.mjs --from /absolute/build/chrome --out /absolute/release --allow-parameter-quarantine analytics_trace_id` |
| Chrome Web Store zip | `node scripts/package-store.mjs` (see [docs/store](store/README.md)) |
| Python source archive and wheel | `python -m build` |

Install the wheel into a clean environment and check its version, `init` and the packaged dashboard. Review the file list: no secrets, logs, certificates, feed caches or personal paths.

## 5. Publish

Tag the release and attach the Chrome zip, the source archive, the wheel and `SHA256SUMS`. Download the files again and verify their checksums.

For dependency changes, regenerate both [hash locks](../requirements/README.md) and run `python -B scripts/audit-dependencies.py --online`.
