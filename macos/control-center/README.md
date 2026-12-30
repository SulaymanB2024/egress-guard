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

Run it from a Git checkout with a current `origin/main`. The check names, and
`--install` refuses to replace, any runtime file whose content main has never
had: a fix made only in the running folder. Commit that change to main first,
byte for byte (it may be changed again in a later commit). Do not squash those
two commits together, or the guard will no longer recognize the running copy.
Nothing is written when any file is refused.

For a dashboard-only update, add `--dashboard-only` to both commands. This
checks or updates only static assets and documentation under `dashboard/`.
The running server reads those files on each request. Reload the dashboard
to see the change. No service restart is needed for this mode.

Use `--core-only` for a reviewed change confined to `dashboard_core.py`.
The check and install leave all other modules and dashboard assets untouched.
This mode requires the same separate dashboard service restart as a full
runtime update. Choose one scope per invocation.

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

The native client reads `/api/connection` for one selected hostname: saved policy,
bounded historical proxy decisions and attribution are separate fields. Unknown
counts stay null; DNS totals do not identify apps or prove a proxy decision was
stopped. Rule changes use the existing authenticated, CSRF-scoped action endpoint
after explicit UI confirmation.

`input_shaper.py` backs Diagnostics → Input shaping: it turns the opt-in [input shaper](../input-shaper/README.md)
on (control file plus a per-user LaunchAgent) and off (agent unloaded and removed), and reads its status line.

Next consolidation boundary: extract the loopback admission, challenge/session
and bounded request decoding into one shared transport module, with separate
route adapters for the wheel and this runtime. Keep runtime-specific policy,
scanner and maintenance imports out of that module. This increment shares the
bounded JSON decoder; it does not merge the two application contracts.
