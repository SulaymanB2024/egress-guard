"""The browser's wire output must already be private before the native receiver reads it."""
from datetime import date, timedelta
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from egress_guard import learning_host
from learn import ingest, path_privacy


@unittest.skipUnless(shutil.which("node"), "Node.js required to exercise the browser producer")
class TelemetryContractTests(unittest.TestCase):
    def test_producer_normalizes_paths_before_session_and_preserves_local_event_day(self):
        cases = [
            "/collect/123", "/api/aabbccdd", "/users/joanne", "/groups/joanne", "/newsletter/joanne",
            "/users/7ca8e387-078c-40c0-9841-f8d001bf338b", "/collect/%31%32", "/assets/pic.jpg?key=private",
            "/auth/private%40example.org", "/%FF", "/api" * 12, "/" * 40, "/", "/{word}/{other}",
        ]
        script = """
          const T = require("./browser/core/telemetry.js");
          const paths = JSON.parse(require("node:fs").readFileSync(0, "utf-8"));
          const current = new Date(), agg = T.create();
          const yesterday = new Date(current.getFullYear(), current.getMonth(), current.getDate() - 1, 23, 59, 59);
          paths.forEach((path, i) => {
            const row = {site: "site-" + i + ".example", party: "cdn.example", type: "image", path};
            T.request(agg, {...row, now: current.getTime()});
            T.blocked(agg, {...row, now: yesterday.getTime()});
          });
          T.feedback(agg, {host:"cdn.example", signal:"undo", detail:"private free text"});
          const session = JSON.stringify([[...agg.rows.values()], agg.feedback]);
          process.stdout.write(JSON.stringify({session, batch: JSON.parse(T.drain(agg))}));
        """
        response = subprocess.run(["node", "-e", script], cwd=Path(__file__).resolve().parents[1],
                                  input=json.dumps(cases), text=True, capture_output=True, check=True, timeout=15).stdout
        for secret in ("joanne", "private", "aabbccdd", "pic.jpg", "newsletter", "collect", "7ca8e387"):
            self.assertNotIn(secret, response)
        payload = json.loads(response)["batch"]
        rows, events = ingest.validate(payload)
        self.assertEqual(rows, payload["observations"])
        self.assertEqual(events, payload["feedback"])
        self.assertEqual(len(rows), 2 * len(cases))
        for row in rows:
            i = int(row["actor"].split("-")[1].split(".")[0])
            expected = path_privacy.normalize_path(cases[i])
            key = path_privacy.encode_key(expected) if expected else ""
            group = "blocked_paths" if row["blocked"] else "paths"
            self.assertEqual(row["features"].get(group, {}), {key: 1} if key and not key.endswith("_zz") else {})
            self.assertEqual(row["day"], (date.today() - timedelta(days=row["blocked"])).isoformat())
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "learn.sqlite3"
            with patch.dict(os.environ, {"EGRESS_LEARN_DB": str(database)}):
                result = learning_host.handle_request({"schema": 1, "command": "ingest", "batch": payload})
            self.assertTrue(result["ok"], result)
            database_connection = sqlite3.connect(database)
            try:
                self.assertEqual(database_connection.execute(
                    "SELECT count(*), SUM(count), SUM(blocked), count(DISTINCT day) FROM observations"
                ).fetchone(), (2 * len(cases), 2 * len(cases), len(cases), 2))
                self.assertEqual(database_connection.execute("SELECT signal, detail FROM feedback").fetchall(), [("undo", None)])
            finally:
                database_connection.close()
