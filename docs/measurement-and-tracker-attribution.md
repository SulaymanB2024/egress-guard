# Measuring filter decisions and attributing destinations

This note describes the separate Egress Guard instrumentation implementation and
the scope of its local measurements. The public release notes list the features
included in each published build.

[Standalone standard-library reference examples](../examples/measurement/README.md)
accompany this note in the source repository. They contain synthetic tests and
no attribution dataset, listeners or installation integration. They are separate
from the tagged 0.2.0 package.

## What gets measured

- The proxy's heartbeat schedules a performance snapshot, including writer
  status, once a minute while active. History retains up to seven days and
  10,080 samples. Resource measurements
  include user and system CPU time for the proxy process, that process's peak
  resident memory, and the host's one- and five-minute load. The collector does
  not enumerate other processes.
- Filter checks are counted by hook, and one in every 16 checks is timed. Fixed
  histogram buckets bound the reported p50 and p95 for sampled checks. These
  are upper bounds, with the largest observed sample used for the overflow
  bucket. The counts and timing describe rule evaluation, not network
  round trips or page-load time.
- Domain summaries group observed TLS-handshake and plaintext HTTP decisions
  by destination hostname, event type, and verdict. Each window retains at most
  2,048 keys. The database retains at most 100,000 detail rows and removes
  whole oldest windows when trimming. The dashboard reports overflow, dropped
  windows and gaps in collection so a partial window is visible as partial.
- CONNECT counts are tunnel requests. A tunnel can carry multiple HTTPS
  requests, and the proxy leaves its encrypted contents opaque. The summaries
  cannot count HTTPS requests, page visits or individual in-page trackers.
  Traffic outside the observed proxy path is outside this measurement.

Authentication applies to both views of the data. The proxy's signed health
response exposes aggregate timings and counters. Hostname detail is available
through the Bearer-authenticated local dashboard. Domain summaries do not
contain request paths, cookies, headers or bodies.

## Reading a busy period

The summary considers complete retained windows inside the requested hour, day
or week. A busy period can exhaust the 100,000 detail rows well before a week.
Check the actual first and last times, gaps, overflow and hidden counts before
comparing periods. Overflow has no destination detail and cannot be attributed.

The window headers and their decisions come from one read-only SQLite snapshot.
The reader checks the captured counts for each window before grouping hosts.
An inconsistent or oversized recording returns an unavailable result. Missing
history is a separate collecting state. The reader releases the database before
calling the host filter and offline attribution provider.

SQLite progress checks stop a review read after 0.6 seconds of thread CPU
time or 2.4 seconds of elapsed time, whichever comes first. Where thread CPU
time is unavailable the reader uses process CPU time. This lets a busy device
briefly deschedule the reader without consuming its entire query budget.
The separate performance reader keeps its 0.6-second elapsed-time limit.

Every eligible recorded destination contributes to the totals. The review list
is a bounded subset. It keeps the 20 busiest groups and the five destinations
with the highest passed counts, then prioritizes other passed decisions.
Up to 64 groups can appear, with at most 20 destinations per group and 420
combined rows. This shares the previous row budget across more groups.
A group total includes its omitted destinations.

Use `coverage.allowed_shown` and `coverage.blocked_shown` to reconcile the
displayed rows with the corresponding matched totals. `coverage.truncated`
means the review list omits matched destinations. The difference between
`events_recorded` and `events_analyzed` counts the decisions excluded by the
host filter. The unclassified sample remains limited to 12 names.

### Checking a period before interpreting the result

Read `state` first. A collecting result has no completed window yet. An
unavailable result has null totals and a reason. The reasons distinguish an
unreadable or inconsistent recording, unavailable attribution and a sample
with only hidden or overflow decisions. Each is different from measuring zero
matches in an eligible sample. Previously loaded stale source data stays
identified as stale. No host sample is returned for a missing catalog.

Compare `coverage.recorded_seconds` with `coverage.requested_seconds`.
Recorded seconds measure the union of complete retained intervals. Overlapping
time counts once. `missing_seconds` includes gaps and uncovered edges.
`overlap_seconds` counts duplicate time and `window_status` says whether the
requested interval is full or partial. This status is about time only. A full
time interval can still have excluded hosts, overflow or a limited review list.
An hour retained from a week supplies one hour of evidence, even if every
recorded decision was classified.

## Attributing a destination

Matching runs offline against one identified public Disconnect revision,
combined with a Public Suffix List snapshot that includes private suffix
boundaries. The reviewed snapshot indexed 8,314 domain keys. Matching uses
an exact hostname or a qualifying suffix and stops at suffix boundaries.
An ambiguous owner or a shared infrastructure boundary can leave a result
unknown. No hostname is sent to Disconnect for classification.

- **Listed tracker** means Disconnect lists the matched domain in a tracker
  category under the attribution rules.
- **Owner only** means the source supports an owner association without a
  qualifying tracker classification.
- **Unknown** means the matcher has no eligible, unambiguous attribution.

These results annotate the destination. They do not establish a request's
purpose or the intent of an owner, and attribution labels do not determine
the proxy's filtering verdict. Disconnect metadata is licensed CC BY-NC-SA
4.0 and stays in a private, separately acquired cache. The public distribution
does not bundle that dataset or claim a commercial-use grant.
[Disconnect source and licensing](https://github.com/disconnectme/disconnect-tracking-protection)
[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)
[Public Suffix List](https://publicsuffix.org/)

## Local fixture results

In a 2,403-line parsing fixture, median runtime fell from 1.002 ms to 0.484 ms.
In a separate 4,096-decision CPU fixture, per-decision measurements were
3.65 µs for the baseline, 3.94 µs with telemetry, and 5.30 µs with telemetry
and the original domain rollup. That last measurement predates the change
that avoids repeated hostname validation for existing rollup keys.

These fixture timings describe specific operations on a local test setup.
They do not measure browsing speed, whole-system overhead, production latency
or the effectiveness of blocking.
