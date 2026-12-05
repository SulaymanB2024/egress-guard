import copy
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from egress_guard import learning_host, native_host
from learn import ingest, path_privacy, store


def frame(value):
    body = json.dumps(value).encode()
    return struct.pack("=I", len(body)) + body


def batch():
    return {"schema": 1, "observations": [{"layer": "browser", "actor": "site.example", "host": "tracker.example",
        "count": 2, "blocked": 1, "features": {"first_ts_min": 100, "last_ts_max": 200,
            "types": {"image": 2}, "paths": {":collect": 1}}}],
        "feedback": [{"host": "tracker.example", "signal": "pause", "site": "site.example", "detail": "private prose"}]}


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "private native registration")
class LearningHostTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / ".cache")
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.state = self.home / "state"
        self.db = self.home / "learn" / "learn.sqlite3"
        self.origin = native_host.extension_origin("a" * 32)
        for setting in (patch.object(native_host.Path, "home", return_value=self.home),
                        patch.dict(os.environ, {"EGRESS_GUARD_DATA": str(self.state), "EGRESS_LEARN_DB": str(self.db)}),
                        patch.object(native_host.sys, "platform", "linux")):
            setting.start(); self.addCleanup(setting.stop)
        native_host.register("a" * 32, learning=True)

    def test_separate_registration_preserves_read_only_receipt_host(self):
        native_host.register("a" * 32)
        manifest = json.loads(native_host.manifest_path("chrome", learning_host.HOST_NAME).read_bytes())
        self.assertEqual(manifest["allowed_origins"], [self.origin])
        launcher = Path(manifest["path"]).read_text()
        self.assertIn("learning-host serve", launcher)
        self.assertIn(str(self.db), launcher)
        self.assertNotIn("learning-host", Path(native_host.manifest_path("chrome")).read_text())
        self.assertFalse(native_host.handle_request({"schema": 1, "command": "ingest", "batch": batch()})["ok"])
        native_host.unregister("a" * 32, learning=True)
        self.assertTrue(native_host.manifest_path("chrome").exists())

    def test_origin_rejection_precedes_payload_read(self):
        incoming = io.BytesIO(frame({"schema": 1, "command": "ingest", "batch": batch()}))
        with self.assertRaises(ValueError):
            learning_host.serve("chrome-extension://" + "b" * 32 + "/", incoming=incoming, outgoing=io.BytesIO())
        self.assertEqual(incoming.tell(), 0)
        self.assertFalse(self.db.exists())

    def test_native_process_frame_reaches_real_sqlite_and_merges(self):
        request = {"schema": 1, "command": "ingest", "batch": batch()}
        for _ in range(2):
            result = subprocess.run([sys.executable, "-I", "-B", "-m", "egress_guard", "learning-host", "serve", self.origin],
                                    input=frame(request), capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(json.loads(result.stdout[4:])["ok"])
        with sqlite3.connect(self.db) as db:
            row = db.execute("SELECT count,blocked,features FROM observations").fetchone()
            self.assertEqual(row[:2], (4, 2))
            features = json.loads(row[2])
            self.assertEqual(features["types"], {"image": 4})
            self.assertEqual(features["first_ts_min"], 100)
            self.assertEqual(features["last_ts_max"], 200)
            self.assertEqual(db.execute("SELECT detail FROM feedback").fetchall(), [(None,), (None,)])

    def test_whole_batch_is_validated_before_store_creation(self):
        bads = []
        for update in ({"count": True}, {"blocked": 3}, {"layer": "proxy"}, {"actor": "https://private.example/path"},
                       {"features": {"cookie_value": "secret"}}, {"features": {"types": {"image": float("inf")}}}):
            value = batch(); value["observations"].append({**value["observations"][0], **update}); bads.append(value)
        value = batch(); value["feedback"].append({"host": "tracker.example", "signal": "unknown"}); bads.append(value)
        for bad in bads:
            with self.subTest(bad=bad), self.assertRaises((ValueError, TypeError)):
                ingest.ingest(bad)
            self.assertFalse(self.db.exists())

    def test_bounds_duplicates_and_unsupported_envelopes(self):
        for raw in (struct.pack("=I", learning_host.MAX_REQUEST_BYTES + 1),
                    struct.pack("=I", 10) + b"{}", frame({"schema": 1, "command": "ingest", "batch": []})):
            output = io.BytesIO()
            try:
                learning_host.serve(self.origin, incoming=io.BytesIO(raw), outgoing=output)
            except ValueError:
                pass
            if output.getvalue():
                self.assertFalse(json.loads(output.getvalue()[4:])["ok"])
        body = b'{"schema":1,"schema":1,"command":"capabilities"}'
        with self.assertRaises(ValueError):
            learning_host.serve(self.origin, incoming=io.BytesIO(struct.pack("=I", len(body)) + body), outgoing=io.BytesIO())
        for request in ({"schema": True, "command": "capabilities"}, {"schema": 1, "command": "ingest", "batch": batch(), "path": "/tmp/other"}):
            self.assertFalse(learning_host.handle_request(request)["ok"])

    def test_receiver_normalizes_paths_and_discards_cut_identifiers(self):
        # The native-store boundary uses strictly structural shapes; the browser
        # producer's legacy redaction fixtures are not exact endpoint evidence.
        cases = [("/collect/123", "/{word}/{num}"), ("/users/short-private", "/{word}/{other}"),
                 ("/api/a1b2c3d4", "/{word}/{hex}"), ("/alice@example.test", "/{other}")]
        for source, expected in cases:
            self.assertEqual(path_privacy.normalize_path(source), expected)
            value = batch()
            value["observations"][0]["features"]["paths"] = {path_privacy.encode_key(source): 1}
            accepted, _ = ingest.validate(value)
            actual = [path_privacy.decode_key(k)[0] for k in accepted[0]["features"]["paths"]]
            self.assertEqual(actual, [expected] if expected else [])
        value = batch(); value["observations"][0]["features"]["paths"] = {":reset:secr_zz": 1}
        self.assertEqual(ingest.validate(value)[0][0]["features"]["paths"], {})

    def test_symlinked_store_is_refused(self):
        other = self.home / "other"; other.write_bytes(b"untouched")
        self.db.parent.mkdir(mode=0o700)
        self.db.symlink_to(other)
        with self.assertRaises(ValueError):
            ingest.ingest(batch())
        self.assertEqual(other.read_bytes(), b"untouched")


if __name__ == "__main__":
    unittest.main()
