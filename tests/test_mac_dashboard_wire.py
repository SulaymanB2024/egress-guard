"""Malformed inputs receive bounded responses on the real Mac adapter HTTP listener."""
import importlib.util
import json
from pathlib import Path
import socket
import threading
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "macos/control-center/dashboard_server.py"
spec = importlib.util.spec_from_file_location("mac_wire_server", SOURCE)
server_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server_module)


class MacDashboardWireTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        app = type("FixtureApplication", (), {"status": lambda _: self.calls.append("status") or {"fixture": True}})()
        self.server = server_module.ProtectionServer(app, "q" * 43, port=0)
        self.errors = []
        self.server.handle_error = lambda *_: self.errors.append("worker error")
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def raw(self, method, target, body=b"", extra=(), *, auto_length=True):
        host = f"127.0.0.1:{self.server.server_port}"
        headers = [f"{method} {target} HTTP/1.1", "Host: " + host, "Origin: http://" + host,
                   "Content-Type: application/json", "Connection: close"]
        if auto_length:
            headers.append(f"Content-Length: {len(body)}")
        headers.extend(extra)
        payload = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=2) as connection:
            connection.sendall(payload)
            connection.shutdown(socket.SHUT_WR)
            response = bytearray()
            while data := connection.recv(8192):
                response.extend(data)
        return bytes(response)

    def test_invalid_targets_are_client_errors_without_route_dispatch(self):
        token = self.server.new_session()
        for method in ("GET", "POST"):
            for target in ("//[", "//other.example/api/status", "http://[invalid/", "/api/status#fragment",
                           "/\\other.example/api/status"):
                with self.subTest(method=method, target=target):
                    response = self.raw(method, target, b"{}", ("Authorization: Bearer " + token,))
                    self.assertTrue(response.startswith(b"HTTP/1.1 400 "), repr(response[:80]))
        self.assertEqual(self.calls, [])
        self.assertEqual(self.errors, [])
        valid = self.raw("GET", "/api/status", extra=("Authorization: Bearer " + token,))
        self.assertTrue(valid.startswith(b"HTTP/1.1 200 "))
        self.assertEqual(self.calls, ["status"])

    def test_duplicate_nonfinite_deep_and_overflow_json_do_not_consume_a_bootstrap(self):
        nonce = self.server.new_bootstrap()
        valid = json.dumps({"token": nonce}).encode()
        bodies = [b'{"token":"wrong","token":"' + nonce.encode() + b'"}',
                  b'{"token":NaN}', b'{"token":Infinity}', b'{"token":-Infinity}', b'{"token":1e999}',
                  b'{"token":' + b"[" * 1100 + b"0" + b"]" * 1100 + b"}",
                  b'{"token":' + b"1" * 40 + b"}"]
        for body in bodies:
            with self.subTest(body=body[:30]):
                response = self.raw("POST", "/api/session", body, ("X-Mac-Guard: 1",))
                self.assertTrue(response.startswith(b"HTTP/1.1 400 "), repr(response[:80]))
                self.assertIn(nonce, self.server.bootstraps)
                self.assertFalse(self.server.sessions)
        self.assertEqual(self.errors, [])
        response = self.raw("POST", "/api/session", valid, ("X-Mac-Guard: 1",))
        self.assertTrue(response.startswith(b"HTTP/1.1 200 "), repr(response[:80]))
        self.assertNotIn(nonce, self.server.bootstraps)
        self.assertEqual(len(self.server.sessions), 1)

    def test_ambiguous_framing_and_content_type_are_rejected(self):
        fixtures = [("Content-Length: 2", "Content-Length: 2"), ("Content-Length: +2",),
                    ("Content-Length: 2", "Transfer-Encoding:"),
                    ("Content-Length: 2", "Content-Type: text/plain")]
        for headers in fixtures:
            with self.subTest(headers=headers):
                response = self.raw("POST", "/api/session", b"{}", headers, auto_length=False)
                self.assertTrue(response.startswith(b"HTTP/1.1 400 "), repr(response[:80]))
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main()
