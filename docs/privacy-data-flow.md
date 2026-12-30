# Privacy data flow

Browser protection works without an account, the Mac proxy, or external enrichment.

The Chrome Web Store copy has no learning, no Mac app connection and no external enrichment, so nothing below applies to
it. Its own policy is [store/privacy-policy.md](store/privacy-policy.md).

## Browser learning

The extension keeps up to 400 sites you visited, for 30 days, to tell which companies follow you between them. The list
stays in Chrome's local storage for the extension. Private windows are left out.

The companion groups observations by the local day of the request, top site and third party. It records
request types, blocked counts, destination hosts, parameter names and whether it saw evidence of an identifier.
These aggregates can still reveal which sites you use.

The companion replaces each path segment with a type before saving a temporary batch or calling the native
receiver. For example, `/users/314` becomes `/{word}/{num}`. The five types are word, number, hexadecimal,
UUID and other. Long paths that cannot fit the feature limit are omitted. The batch excludes raw path text,
query values, cookie values and feedback prose. The separate browser rule engine can still use exact eligible
endpoints locally. A path shape alone never authorizes a blocking rule.

Chrome session storage holds pending aggregates in memory. Turning learning off clears pending batches and
invalidates late cookie lookups and native discovery. Re-enabling learning starts a fresh batch. A send already
handed to the receiver may complete. The setting does not erase prior native history or saved browser rules.
If the worker cannot read the setting, it keeps learning off for that session.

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
feedback commit in one SQLite transaction. The receiver repeats the path privacy check and discards any legacy feedback prose.
A failed batch is dropped. New observations arriving during a send stay separate for the next flush.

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
