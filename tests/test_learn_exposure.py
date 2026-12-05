"""The daily exposure number: what counts, what stays apart, and a missing source is never a zero."""
import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from learn_support import LearnCase
from learn import exposure, store

DAY, TODAY = "2026-12-03", "2026-12-04"


def ts(day, hour=12, minute=0):
    y, m, d = map(int, day.split("-"))
    return datetime(y, m, d, hour, minute).timestamp()


def browser(site, host, count=5, blocked=0, day=DAY, ids=2, **features):
    return {"day": day, "layer": "browser", "actor": site, "host": host, "site": site, "count": count, "blocked": blocked,
            "features": {"id_query": ids, "first_ts_min": int(ts(day, 0, 5)), "last_ts_max": int(ts(day, 23, 50)), **features}}


def app(process, host, count=3, blocked=0, day=DAY):
    return {"day": day, "layer": "proxy", "actor": process, "host": host, "count": count, "blocked": blocked}


class ExposureTest(LearnCase):
    def setUp(self):
        super().setUp()
        root = Path(self.dir.name)
        self.state, self.dns, self.chrome = root / "state", root / "dns", root / "chrome"
        for folder in (self.state, self.dns / "lists", self.dns / "log", self.chrome):
            folder.mkdir(parents=True)
        (self.state / "tracker-attribution.json").write_text(json.dumps({
            "entities": {"entities": {"Newsco": {"properties": ["news.example", "newsco-metrics.example"]}}},
            "services": {"categories": {
                "Analytics": [{"Countco": {"https://countco.example": ["countco.example"]}}],
                "Anti-fraud": [{"Riskco": {"https://riskco.example": ["riskco.example"]}}],
                "Content": [{"Shopco": {"https://shopco.example": ["shopco.example"]}}]}}}))
        (self.dns / "lists" / "allowed-names.txt").write_text("# generated\nkept.pixel.example\n=exact.kept.example\n")
        self.snap("l1", "tracker", "2026-11-20", [
            "pixel.example", "kept.pixel.example", "log.signin.example", "metrics.shopco.example", "sdk.analytics.example",
            "telemetry.maker.example", "refused.example", "stripe.com", "newsco-metrics.example"])
        self.snap("m1", "malware", "2026-11-20", ["bad.example"])
        self.paths = exposure.Paths(learn_db=store.db_path(), guard_state=self.state, dns_dir=self.dns, chrome_dir=self.chrome)

    def observe(self, *rows):
        store.add_observations(self.db, rows)

    def compute(self, **kw):
        return exposure.compute(self.paths, DAY, 14, today=TODAY, **kw)

    def ledger(self, passed, day=DAY, until=(23, 55), blocked=()):
        db = sqlite3.connect(self.state / "ledger.sqlite3")
        db.executescript("CREATE TABLE IF NOT EXISTS domain_windows(id INTEGER PRIMARY KEY, started_at REAL, ended_at REAL);"
                         "CREATE TABLE IF NOT EXISTS domain_counts(window_id INTEGER, host TEXT, event TEXT, decision TEXT, count INTEGER);")
        with db:
            first = db.execute("INSERT INTO domain_windows(started_at, ended_at) VALUES(?,?)", (ts(day, 0, 1), ts(day, 0, 2))).lastrowid
            db.execute("INSERT INTO domain_windows(started_at, ended_at) VALUES(?,?)", (ts(day, *until) - 60, ts(day, *until)))
            for host, decision in [(h, "passed") for h in passed] + [(h, "blocked") for h in blocked]:
                db.execute("INSERT INTO domain_counts VALUES(?,?,?,?,?)", (first, host, "tls_handshake", decision, 2))
        db.close()

    def test_never_learned_parties_keep_their_function(self):
        functions = exposure.functional_parties(exposure.Paths().learner_js.read_text(encoding="utf-8"))
        self.assertEqual([functions[h] for h in ("px-cloud.net", "google.com", "stripe.com", "okta.com", "onetrust.com")],
                         ["fraud check", "fraud check", "payment", "sign-in", "consent"])

    def test_lab_leave_verdicts_apply_where_they_were_reviewed(self):
        verdicts = exposure.lab_verdicts(exposure.Paths().verdicts)
        self.assertEqual(verdicts["px-cloud.net"], ("fraud check", frozenset()))
        self.assertEqual(verdicts["piano.io"], ("needed to work", frozenset({"bbc.com", "npr.org"})))
        self.assertNotIn("bing.com", verdicts)  # left on one Microsoft page, a tracker elsewhere

    def test_allow_list_formats(self):
        allowed = exposure.Allowed(["metrics.icloud.com  # why", "=one.example", "smetrics.*"])
        self.assertTrue(allowed("a.metrics.icloud.com") and allowed("one.example") and allowed("smetrics.shop.example"))
        self.assertFalse(allowed("two.one.example"))

    def test_chrome_counts_only_trackers_that_received_an_identifier(self):
        self.observe(
            browser("news.example", "pixel.example", hosts={"a.pixel.example": 5}),          # listed: counts
            browser("shop.example", "countco.example", hosts={"countco.example": 5}),        # Disconnect analytics: counts
            browser("news.example", "newsco-metrics.example"),                               # the site's own company
            browser("shop.example", "riskco.example"),                                       # fraud check
            browser("shop.example", "stripe.com"),                                           # payment, though listed
            browser("shop.example", "quiet.example", ids=0),                                 # no identifier
            browser("shop.example", "stopped.example", count=4, blocked=4, hosts={"stopped.example": 4}),
            browser("shop.example", "plain.example"))                                        # not on any list
        latest = self.compute()["latest"]
        self.assertEqual((latest["parties"], latest["chrome"]), (2, 2))
        self.assertEqual(latest["apart"]["fraud check"], ["riskco.example"])
        self.assertEqual(latest["apart"]["payment"], ["stripe.com"])
        self.assertEqual(latest["apart"]["unlisted"], ["plain.example"])

    def test_a_blocked_log_host_does_not_make_the_whole_service_a_tracker(self):
        hosts = {"app.signin.example": 10, "log.signin.example": 40}
        self.observe(browser("a.example", "signin.example", count=50, blocked=40, ids=9, hosts=hosts,
                             blocked_by={"trackers": 40}))
        self.assertEqual(self.compute()["latest"]["chrome"], 0)
        # More requests to the listed host than were blocked: some of what went out reached it.
        self.observe(browser("b.example", "shopco.example", count=20, blocked=2, ids=3,
                             hosts={"www.shopco.example": 5, "metrics.shopco.example": 15}, blocked_by={"trackers": 2}))
        self.assertEqual([p["party"] for p in self.compute()["top_parties"]], ["shopco.example"])

    def test_allowed_and_dns_refused_are_beside_the_number(self):
        self.observe(browser("news.example", "pixel.example", hosts={"kept.pixel.example": 5}),
                     browser("news.example", "refused.example", hosts={"refused.example": 5}))
        (self.dns / "log" / "blocked-names.log").write_text(f"[{DAY} 10:00:00]\t127.0.0.1\trefused.example\trefused.example\n")
        latest = self.compute()["latest"]
        self.assertEqual(latest["chrome"], 0)
        self.assertEqual(latest["apart"]["refused by DNS"], ["refused.example"])
        self.assertEqual(latest["stopped"]["dns_lookups"], 1)

    def test_apps_scripts_and_the_unnamed_system_proxy(self):
        self.observe(app("Excel", "sdk.analytics.example"), app("Maker", "telemetry.maker.example"),
                     app("python3.12", "pixel.example"), app("Excel", "ordinary.example"), app("Excel", "bad.example"),
                     app("Other", "pixel.example", count=4, blocked=4),
                     browser("news.example", "countco.example"))
        self.ledger(["sdk.analytics.example", "metrics.shopco.example", "countco.example", "news.example"], blocked=["pixel.example"])
        latest = self.compute()["latest"]
        self.assertEqual((latest["apps"], latest["chrome"], latest["parties"]), (1, 1, 2))
        self.assertEqual(latest["apart"]["own telemetry"], ["Maker → telemetry.maker.example"])
        self.assertEqual(latest["apart"]["scripts"], ["python3.12 → pixel.example"])
        self.assertEqual(latest["stopped"]["app_connections"], 4)
        # countco is Chrome's, sdk.analytics is already counted for Excel; only the shop's metrics host is unnamed.
        self.assertEqual(latest["unnamed"], 1)

    def test_a_missing_source_is_marked_not_zero(self):
        self.observe(app("Excel", "sdk.analytics.example"))
        data = self.compute()
        self.assertEqual((data["latest"]["parties"], data["latest"]["apps"]), (None, 1))
        self.assertIsNone(data["week"]["average"])
        self.assertIsNone(data["latest"]["chrome"])
        self.assertEqual(data["latest"]["coverage"]["state"], "none")
        self.assertEqual([t["parties"] for t in data["trend"][:-1]], [None] * 13)
        self.assertEqual(len(data["trend"]), 14)

    def test_telemetry_that_stops_early_is_partial(self):
        row = browser("news.example", "pixel.example")
        row["features"]["last_ts_max"] = int(ts(DAY, 13))
        self.observe(row)
        self.ledger(["ordinary.example"])
        self.assertEqual(self.compute()["latest"]["coverage"], {"state": "partial", "from": "00:05", "to": "13:00"})

    def test_a_tracker_pause_on_the_day_is_said(self):
        self.observe(browser("news.example", "pixel.example"))
        (self.state / "filter-controls.json").write_text(json.dumps({"tracker_pause_until": ts(DAY, 23, 47)}))
        data = self.compute()
        self.assertEqual(data["latest"]["paused_until"], "23:47")
        self.assertIn("paused until 23:47", exposure.summary(data)[0])

    def test_chrome_profiles_without_the_companion_are_named(self):
        for name, path in (("Profile 2", "/x/Egress Guard/companion/chrome"), ("Profile 5", "/x/other")):
            (self.chrome / name).mkdir()
            (self.chrome / name / "History").write_text("")
            (self.chrome / name / "Secure Preferences").write_text(json.dumps({"extensions": {"settings": {"id": {"path": path}}}}))
        self.assertEqual(self.compute()["chrome_profiles"], {"measured": ["Profile 2"], "unmeasured": ["Profile 5"]})

    def test_writes_finished_days_only_and_renders_safely(self):
        self.observe(browser("news.example", "pixel.example", hosts={"<b>.pixel.example": 5}),
                     browser("news.example", "pixel.example", day=TODAY),
                     app("<script>", "sdk.analytics.example"))
        data = self.compute()
        exposure.write(self.paths, data)
        rows = self.db.execute("SELECT day, name, value FROM metrics WHERE name LIKE '%exposure%'").fetchall()
        self.assertEqual({day for day, _, _ in rows}, {DAY})
        self.assertIn((DAY, "exposure.parties", 2.0), rows)
        self.assertIn((DAY, "weekly.exposure.days_measured", 1.0), rows)
        self.assertEqual(stat.S_IMODE(os.stat(self.paths.out).st_mode), 0o600)
        exposure.write(self.paths, data)  # a re-run replaces, never doubles
        self.assertEqual(len(self.db.execute("SELECT * FROM metrics WHERE name LIKE '%exposure%'").fetchall()), len(rows))
        with mock.patch.object(store, "today", return_value=TODAY):
            page = exposure.report_section(self.paths)
        self.assertIn("What trackers got from this Mac", page)
        self.assertNotIn("<script>", page)
        self.assertTrue(exposure.summary(data)[0].startswith(f"exposure {DAY}: 2 tracking companies"))

    def chrome_with(self, **profiles):
        for name, path in profiles.items():
            folder = self.chrome / name.replace("_", " ")
            folder.mkdir()
            (folder / "History").write_text("")
            (folder / "Secure Preferences").write_text(json.dumps({"extensions": {"settings": {"id": {"path": path}}}}))

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_run_that_cannot_read_chrome_still_warns(self):
        # macOS refuses the scheduled run other apps' data: the warning must not just disappear.
        self.chrome_with(Profile_2="/x/Egress Guard/companion/chrome", Profile_5="/x/other")
        self.observe(browser("news.example", "pixel.example"))
        exposure.write(self.paths, self.compute())  # a run that can read keeps what it found
        self.chrome.chmod(0)
        self.addCleanup(self.chrome.chmod, 0o700)
        data = self.compute()
        reading = data["chrome_profiles"]
        self.assertEqual((reading["unreadable"], reading["unmeasured"]), (True, ["Profile 5"]))
        exposure.write(self.paths, data)
        self.assertEqual(json.loads(self.paths.profiles.read_text())["unmeasured"], ["Profile 5"])
        with mock.patch.object(store, "today", return_value=TODAY):
            page = exposure.report_section(self.paths)
        self.assertIn("could not read Chrome", page)
        self.assertIn(f"on {reading['checked']}, these profiles were in use without the companion and are not measured: Profile 5", page)
        self.paths.profiles.unlink()  # never read: say so rather than nothing
        self.assertIn("cannot be named", "\n".join(exposure.summary(self.compute())))

    def test_finding_no_profile_while_the_companion_reports_is_not_believed(self):
        self.assertNotIn("unreadable", self.compute()["chrome_profiles"])  # nothing reported, nothing to doubt
        self.observe(browser("news.example", "pixel.example"))
        self.assertTrue(self.compute()["chrome_profiles"]["unreadable"])

    def test_coverage_times_from_another_day_say_their_date(self):
        row = browser("news.example", "pixel.example")
        row["features"].update(first_ts_min=int(ts("2026-12-02", 23, 57)), last_ts_max=int(ts(DAY, 12, 47)))
        self.observe(row)
        self.ledger(["ordinary.example"])
        data = self.compute()
        self.assertEqual(data["latest"]["coverage"], {"state": "partial", "from": "Dec 2 23:57", "to": "Dec 3 12:47"})
        exposure.write(self.paths, data)
        with mock.patch.object(store, "today", return_value=TODAY):
            self.assertIn("Chrome data only Dec 2 23:57–Dec 3 12:47", exposure.report_section(self.paths))

    @unittest.skipUnless(os.access("/usr/bin/python3", os.X_OK), "no system Python")
    def test_the_scheduled_interpreter_loads_every_step(self):
        # launchd runs /usr/bin/python3, usually older than the Python the tests run under. Steps import some modules
        # only inside main(), so those are named too.
        code = ("import importlib, learn.nightly; "
                "[importlib.import_module(m) for m in (*learn.nightly.STEPS, 'learn.browser_classifier', 'learn.ingest')]")
        tools = "/Library/Developer/CommandLineTools"
        env = {**os.environ, "DEVELOPER_DIR": tools} if os.path.isdir(tools) else None
        done = subprocess.run(["/usr/bin/python3", "-B", "-c", code], cwd=exposure.ROOT, env=env, capture_output=True,
                              text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])

    def test_report_section_works_out_a_newer_day_without_writing(self):
        # The nightly renders the report before the exposure step, so the saved run is a day behind.
        self.observe(browser("news.example", "pixel.example"))
        exposure.write(self.paths, exposure.compute(self.paths, "2026-12-02", today=DAY))
        saved = self.paths.out.read_text()
        with mock.patch.object(store, "today", return_value=TODAY):
            page = exposure.report_section(self.paths)
        self.assertIn(f"Tracking companies, {DAY}", page)
        self.assertEqual(self.paths.out.read_text(), saved)
        self.assertFalse(self.db.execute("SELECT 1 FROM metrics WHERE day=? AND name LIKE 'exposure.%'", (DAY,)).fetchone())

    def test_report_section_is_empty_before_the_first_run(self):
        self.assertEqual(exposure.report_section(self.paths), "")

    def test_the_report_loads_when_the_classifier_does_not(self):
        code = "import sys; sys.modules['learn.browser_classifier'] = None; import learn.metrics"
        done = subprocess.run([sys.executable, "-B", "-c", code], cwd=exposure.ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_report_section_never_breaks_the_report(self):
        self.paths.out.write_text(json.dumps({"schema": exposure.SCHEMA, "day": TODAY}))  # fields missing
        said = io.StringIO()
        with mock.patch.object(store, "today", return_value=TODAY), contextlib.redirect_stderr(said):
            self.assertEqual(exposure.report_section(self.paths), "")
        self.assertIn("KeyError", said.getvalue())
        self.paths.out.write_text(json.dumps({"schema": exposure.SCHEMA, "day": "2026-01-01"}))
        with mock.patch.object(exposure, "compute", side_effect=sqlite3.OperationalError("a/private/path")), \
                contextlib.redirect_stderr(said):
            self.assertEqual(exposure.report_section(self.paths), "")
        self.assertNotIn("private", said.getvalue())


if __name__ == "__main__":
    unittest.main()
