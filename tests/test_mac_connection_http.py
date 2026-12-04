import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "macos/control-center/dashboard_server.py"
spec = importlib.util.spec_from_file_location("mac_connection_server", SOURCE)
server_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server_module)


class ReadOnlyApplication:
    def __init__(self):
        self.calls = []

    def connection(self, host):
        self.calls.append(host)
        if host != "tracker.example":
            raise ValueError("Enter one public hostname.")
        return {"host": host, "policy": {"decision": "allowed"}, "observation": {"passed": 7}}


class MacConnectionHTTPTests(unittest.TestCase):
    def setUp(self):
        self.app = ReadOnlyApplication()
        self.server = server_module.ProtectionServer(self.app, "x" * 43, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.session = self.server.new_session()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def get(self, path, *, auth=True, origin=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        headers = {"Origin": origin or self.server.origin}
        if auth:
            headers["Authorization"] = "Bearer " + self.session
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        result = response.status, json.loads(response.read())
        conn.close()
        return result

    def test_authenticated_detail_is_readonly_and_scoped(self):
        status, result = self.get("/api/connection?host=tracker.example")
        self.assertEqual(status, 200)
        self.assertEqual(result["observation"]["passed"], 7)
        self.assertEqual(self.app.calls, ["tracker.example"])

    def test_no_auth_or_foreign_origin_cannot_read_history(self):
        self.assertEqual(self.get("/api/connection?host=tracker.example", auth=False)[0], 401)
        self.assertEqual(self.get("/api/connection?host=tracker.example", origin="https://other.example")[0], 403)
        self.assertEqual(self.app.calls, [])

    def test_extra_duplicate_and_missing_host_are_rejected_before_app(self):
        for path in ("/api/connection", "/api/connection?host=tracker.example&host=other.example",
                     "/api/connection?host=tracker.example&action=block", "/api/connection?tracker.example"):
            self.assertEqual(self.get(path)[0], 400)
        self.assertEqual(self.app.calls, [])

    def test_invalid_hostname_does_not_become_a_path_or_command(self):
        self.assertEqual(self.get("/api/connection?host=%2Fetc%2Fpasswd")[0], 400)
