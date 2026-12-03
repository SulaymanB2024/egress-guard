# Mac Protection product design

This local dashboard is for one operator who needs a quick protection check, a way to diagnose an unexpected block, and a safe way to reverse a rule change. Its source of truth is the running Mac service.

| Screen | Decision | Interface |
| --- | --- | --- |
| Overview | Am I protected, what did it block today and why, and what is getting better? | One state word (Protected, Reduced, Paused, Unprotected) with its cause. The path shows the browser companion, filtering proxy and DNS filter in traffic order, each with a state word and one number. Today: blocks with the reason that caught each one and the apps they were for. The learning loop in five steps. Needs attention and a domain check close the page. |
| Getting better | What is the learning system improving, and is anything learned in force? | Five steps (watch, label, learn, trial, on) with counts and honest states, rollbacks after breakage, Chrome counts from the companion, lead time over the public lists, the nightly run and the cost to browsing. Empty parts say what will appear and when. |
| Activity | What did the proxy record, and which tracker owners appeared? | Search the recent sample by hostname and decision. Keep historical reason and timestamp on the event. Selecting a domain opens its current policy in Rules, with a return path that retains the filters. |
| Rules | What would happen now, and can I change it safely? | Current verdict, reason and expiry before write controls. Temporary allows scope to a single hostname. Manual blocks cover the domain and subdomains. List and reverse active changes. |
| System | Is protection healthy, and does anything need my intervention? | Group proxy routing and feed freshness separately from canary polling, Mac updates, and verified security settings. Show an administrator action only when the maintenance report supplies one. |

- A pause uses service-approved durations and has a visible end time and a resume path. Malware rules still apply while only ad and tracker filtering is paused.
- The system proxy evaluates visible hostnames for apps that use it. HTTPS content stays encrypted. The activity sample represents available proxy records, with hostname blocks grouped by day.
- Insights uses forward-recorded TLS and plain HTTP filtering decisions. The period selector displays actual coverage, with unknown ownership and missing intervals visible. Tracker listings identify a domain match. The originating app and page are unknown.
- Proxy counters and timing samples cover the current guard process. Rates use completed observed intervals, with gaps across missing snapshots and process restarts. The view has collecting and unavailable states for new or missing measurements.
- A canary notification count can include setup tests. Polling health and notification history are independent. No canary secret, placement path, or test trigger belongs in the interface.
- File scan uses ClamAV to check one file selected through the Mac picker. Show the actual engine and definition readiness, the last operation outcome, and a definition update control when supported. A limited scan is reported as incomplete.
- Local controls require a current authenticated snapshot. Progress, confirmation, failure, expiry and the launcher recovery path all have explicit states. Use browser Back or the return link to pick up an activity investigation.

Since Dec 1, 2026 the interface uses the shared Egress Guard design system (`egress-guard-public/docs/design`): paper and ink, colour only for state (protected, reduced, unprotected), light and dark. Tracker owners are a tab in Activity; speed and resources live in System. A desktop sidebar becomes a five-item row on phone. Plain-language text is primary, with fixed-width type reserved for hostnames and timestamps. Layouts and controls are checked at 390px and 1440px.

December 3 direction supersedes the green-tinted palette: neutral Mac-like chrome and monochrome charts, with restrained colour for state. Overview starts with passed decisions to listed tracker hosts, their recorded period and destinations; a hostname opens its current rule explanation. Blocked totals and compact layer coverage follow. Unclassified and missing records remain visible. Unknown or stale layers cannot establish full protection. System includes the latest local evaluation outcome, including explicit exposure and untested states.
