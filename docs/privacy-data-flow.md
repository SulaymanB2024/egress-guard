# Privacy data flow

Browser protection works without an account, the Mac proxy, or external enrichment.

## Browser learning

The extension keeps aggregate counts for a site and third party: request types, blocked counts, destination hosts,
parameter names, normalized endpoint paths, and whether identifier evidence was present. Query values and cookie
values are not part of these aggregates. The collector and receiver redact common path identifiers, including UUIDs,
email addresses, account IDs, opaque tokens, and values under account/reset/auth routes. This is pattern-based
normalization, not a guarantee that every arbitrary short identifier can be distinguished from a static route name.
Normalized placeholders cannot authorize an exact-path learned blocking rule.

Learning inside the browser is unchanged when sharing is unavailable. Temporary daily aggregates use Chrome session
storage; older temporary aggregates from before path redaction are not restored.

## Optional local sharing

Learning batches use `runtime.sendNativeMessage`, not HTTP. A system proxy claiming `guard: "egress-guard"` receives
no aggregates. There is no network fallback. The separately registered `org.egress_guard.learning` host accepts one
bounded message from one exact extension origin and writes to its installation-bound database. The read-only
`org.egress_guard.receipts` host retains its separate contract.

With the Python package installed, register the learning receiver explicitly:

```sh
egress-guard learning-host register --extension-id danbhmcinakkkkbobacafgidgkfibfmg
```

Use the ID shown by Chrome for your installation. Then open the extension's Details & settings → Settings and connect local
learning. Optional native-messaging permission is requested only after that click. Registration can be removed with
the same command using `unregister` instead of `register`.

The receiver rejects unknown commands, fields, feature groups, invalid hostnames, non-finite numbers, duplicate JSON
fields, oversized frames, and invalid counts before writing. The whole batch is validated first; observations and
feedback commit in one SQLite transaction. Arbitrary feedback prose is discarded. A failed batch is dropped by the
extension instead of being queued or automatically retried.

The host uses a private launcher, exact Chrome-origin registration, bounded read deadline and fixed local database.
Native messaging avoids a network proxy; it does not isolate malicious software already running as the same OS user.
See [Chrome's native messaging documentation](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging).

The shared database retains daily aggregates and feedback for offline learning. It currently has **no automatic
expiry** for those tables; disconnecting sharing stops future ingestion but does not erase existing history.
Existing historical paths written by older versions are not retroactively rewritten by this update.

## External requests

Public block-list and reference-data updates download their published datasets. Domain hostname enrichment is
disabled by default. Enabling it requires a local policy naming each authorized hostname and an HTTPS resolver.
Internal namespaces, configured corporate suffixes, and known private destination addresses override that permission
before a query is built. Unknown hosts are not implicitly admitted because they end in a public suffix.

No DNS preflight is used to decide whether a name is safe to disclose. A custom resolver failure never falls back to
a public resolver. See the [enrichment policy](learning-domain.md#optional-external-dns-enrichment) for configuration,
source-evidence limits, and the `--no-enrichment` override.

## Evaluation outcomes

Passing a test means its assertion ran correctly. A passing collector can report a privacy exposure. Reports keep
`PASS`, `LEAK`, `FAIL`, `ERROR`, and `NOT_TESTED` distinct; protection earns credit only with a working unprotected
control. Fingerprint linkability, cache respawning and page/worker privacy-signal consistency remain measured cases,
not blanket anonymity claims. See the [browser limitations](browser-companion-limits.md).
