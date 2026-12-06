# Opt-in managed-Chromium feasibility lab

**Synthetic only.** This is not a release builder, live configuration tool, or an installation recipe for the owner's Mac. The normal companion never imports the new core files. No account, enrollment, sudo, host policy/profile changes, public browsing or real identifier ingestion.

After a serialized heavy-run slot is assigned in `claims.md`, the Linux harness requires a pre-existing **local** Docker daemon, at least 5 GB free, and a frozen, ordinary Chrome artifact supplied read-only by its owner. The Docker image can be prepared in that assigned slot:

```sh
docker build -t egress-guard-managed-lab:local lab/managed
# Uses explicit --managed-webrequest-lab inside the disposable container.
lab/managed/run-container.sh /path/to/frozen/chrome
lab/managed/run-container.sh /path/to/frozen/chrome --card
# Only in a coordinated quiet slot; aborts whenever host/guest load gate fails.
lab/managed/run-container.sh /path/to/frozen/chrome --cost-study --rounds 200
```

The runner refuses a remote Docker context, pre-existing policy file, or non-networkless container. It signs **temporary fixture-only CRX3** packages with a new disposable key, keeps the original DNR rules and locally substitutes only the exact synthetic parity rule in the managed arm, and uses the ordinary Linux local policy provider inside an empty tmpfs policy directory. Both packages are policy-installed from the isolated loopback updater, not loaded unpacked. The browser's admin install type and held blocking permission must read back; real receiver tests are the authority. The lab browser version is reported, not assumed to be the owner's version. The test profiles, policy, CRXs, key and raw synthetic marker are not retained. Output is fixed labels/counts and per-case verdicts only. The runner does not bring up Docker/Colima or alter any pre-existing container.

Extra fixture: a pre-request block with the same synthetic rule in DNR, a response-header-dependent known and unknown script, ordinary script controls, an admitted first-party POST and wrong-value/leaf/route controls. Require real receiver absence, not merely no script execution, plus native cancellation counts. The common 35-case suite and its original journeys/receiver semantics run in plain, matched standard and strict arms; incomplete cases remain null. The paired timing study uses exact unchanged clean and tracker-heavy lab pages and alternating arm order, 200 fixed pairs by default, conservative exact binomial paired median interval. Cost is qualified only if host and guest one-minute load stay at or below half their cores and both intervals have upper ≤ +3 ms and width ≤ 5 ms. Narrow fixture listeners do **not** represent a future full managed filter's overhead. A future load-invariant gate must cover synchronous worker cost as well as page work.

Focused unit tests (no Docker or Chrome):

```sh
node --test tests/browser/webrequest*.test.cjs
```

Current qualification state and deployment recommendation: [ADR](../../docs/architecture/managed-chrome-webrequest.md) · [one-page owner memo](../../docs/architecture/managed-chrome-owner-memo.md).
