# Mac control-center adapter

This is the source for the existing Mac runtime's five-view dashboard. The native
Swift app lives in the sibling `egress-guard-dns` repository. The portable wheel
keeps its own dashboard and policy contract.

The runtime predates the package and supplies `guard`, `status`, `scanner_service`,
`update_blocklists`, `dashboard_insights` and its existing private state. These
adapters preserve that contract. They do not migrate or activate the proxy.

From this checkout, check or install into that existing runtime:

```sh
python3 scripts/sync-mac-control-center.py /absolute/existing-runtime
python3 scripts/sync-mac-control-center.py /absolute/existing-runtime --install
```

The installer copies only named source files. It never copies keys, rules, logs,
certificates or data, and never restarts a service. Restart only the existing
Mac dashboard service after its tests pass. Existing browser sessions must
reconnect through the launcher after a dashboard restart.

`evaluation_status.py` and the shared learning store are copied from their owning
sources rather than maintained here. The nightly health reader prefers bounded
structured status; older installations retain a bounded legacy-log fallback.
See [the architecture audit](../../docs/audits/architecture-2026-12-03.md) for the
remaining live/package differences and [privacy evaluations](../../docs/privacy-evaluation.md)
for repeatable tests and interpretation.
