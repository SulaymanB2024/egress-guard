"""Authenticated, loopback-only control surface for this Mac's protection."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import plistlib
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

try:
    from bounded_json import loads as bounded_json_loads
except ModuleNotFoundError:
    from egress_guard.bounded_json import loads as bounded_json_loads

HERE = Path(__file__).resolve().parent
STATE = Path.home() / "Library/Application Support/egress-guard"
PYTHON = Path.home() / ".local/share/uv/tools/mitmproxy/bin/python"
LABEL = "dev.sulayman.mac-protection"
AGENT = Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
PORT = 17983
SESSION_SECONDS = 8 * 3600
CHALLENGE_SECONDS = 60
MAX_CONNECTIONS = 8
REQUEST_SECONDS = 15
MAX_BODY = 8192
TOKEN_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"


def valid_token(value):
    return isinstance(value, str) and len(value) == 43 and all(char in TOKEN_CHARS for char in value)


def launcher_proof(key, role, origin, client, challenge):
    # Separate proof roles and bind the exchange to the address the launcher opened.
    message = f"egress-guard/v1:{role}:{origin}:{client}:{challenge}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def private_write(path: Path, data: bytes) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def installation_token(state: Path = STATE) -> str:
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("The protection state directory must be private to this user")
    path = state / "dashboard-token"
    if not path.exists():
        value = secrets.token_urlsafe(32)
        # Exclusive creation avoids replacing a token another local process just made.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w") as handle:
                handle.write(value)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("The dashboard key must be a private regular file")
    value = path.read_text().strip()
    if not valid_token(value):
        raise RuntimeError("The dashboard key is invalid")
    return value


class ProtectionServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, application, token: str, port: int = PORT, static: Path | None = None):
        self.application = application
        self.installation_key = token
        self.static = static or HERE / "dashboard"
        self.sessions: dict[str, dict] = {}
        self.bootstraps: dict[str, float] = {}
        self.challenges: dict[str, tuple[float, str]] = {}
        self.session_lock = threading.Lock()
        self.admission = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"

    def process_request(self, request, client_address):
        if not self.admission.acquire(blocking=False):
            try:
                request.settimeout(0.2)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.admission.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.admission.release()

    def new_session(self):
        with self.session_lock:
            now = time.monotonic()
            self.sessions = {key: value for key, value in self.sessions.items() if value["expires"] > now}
            if len(self.sessions) >= 64:
                oldest = min(self.sessions, key=lambda key: self.sessions[key]["expires"])
                self.sessions.pop(oldest)
            key = secrets.token_urlsafe(32)
            self.sessions[key] = {"csrf": secrets.token_urlsafe(32), "expires": now + SESSION_SECONDS}
            return key

    def new_bootstrap(self):
        with self.session_lock:
            now = time.monotonic()
            self.bootstraps = {key: expiry for key, expiry in self.bootstraps.items() if expiry > now}
            if len(self.bootstraps) >= 64:
                self.bootstraps.pop(next(iter(self.bootstraps)))
            key = secrets.token_urlsafe(32)
            self.bootstraps[key] = now + CHALLENGE_SECONDS
            return key

    def new_challenge(self, client):
        with self.session_lock:
            now = time.monotonic()
            self.challenges = {key: value for key, value in self.challenges.items() if value[0] > now}
            if len(self.challenges) >= 64:
                self.challenges.pop(next(iter(self.challenges)))
            nonce = secrets.token_urlsafe(32)
            self.challenges[nonce] = (now + CHALLENGE_SECONDS, client)
            proof = launcher_proof(self.installation_key, "server", self.origin, client, nonce)
            return {"challenge": nonce, "proof": proof}

    def consume_challenge(self, nonce, client, proof):
        with self.session_lock:
            expires, expected_client = self.challenges.pop(nonce, (0, ""))
        if expires <= time.monotonic() or client != expected_client:
            return False
        expected = launcher_proof(self.installation_key, "client", self.origin, client, nonce)
        return hmac.compare_digest(proof, expected)

    def consume_bootstrap(self, key):
        with self.session_lock:
            return self.bootstraps.pop(key, 0) > time.monotonic()


class Handler(BaseHTTPRequestHandler):
    server_version = "MacProtection"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def handle_one_request(self):
        def expire():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        deadline = threading.Timer(REQUEST_SECONDS, expire)
        deadline.daemon = True
        deadline.start()
        try:
            super().handle_one_request()
        except ConnectionError:
            self.close_connection = True
        finally:
            deadline.cancel()

    def log_message(self, *_):
        # Never record authentication material, user domains or full URLs.
        return

    def send_error(self, code, message=None, explain=None):
        # The base handler may include malformed request text in parse errors.
        super().send_error(code)

    def reply(self, code, payload=None, *, mime="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload or {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def context_ok(self, *, post=False):
        expected = self.server.origin
        if not self.path.startswith("/"):
            self.reply(400, {"message": "Invalid local control path"})
            return False
        if len(self.headers.get_all("Host", [])) != 1 or self.headers.get("Host") != urlsplit(expected).netloc:
            self.reply(403, {"message": "Use the local Mac Protection address"})
            return False
        origins = self.headers.get_all("Origin", [])
        if (post or origins) and origins != [expected]:
            self.reply(403, {"message": "This action must come from Mac Protection"})
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.reply(403, {"message": "Cross-site requests are not allowed"})
            return False
        return True

    def session(self):
        authorizations = self.headers.get_all("Authorization", [])
        if len(authorizations) != 1 or not authorizations[0].startswith("Bearer "):
            return None
        value = authorizations[0].removeprefix("Bearer ")
        if not valid_token(value):
            return None
        with self.server.session_lock:
            session = self.server.sessions.get(value)
            if session and session["expires"] > time.monotonic():
                return session
        return None

    def require_session(self, *, csrf=False):
        session = self.session()
        if not session:
            self.reply(401, {"message": "Open the Mac Protection launcher to sign in locally"})
            return None
        if csrf and not hmac.compare_digest(self.headers.get("X-CSRF-Token", "").encode(), session["csrf"].encode()):
            self.reply(403, {"message": "Refresh the dashboard before changing protection"})
            return None
        return session

    def request_target(self):
        try:
            # BaseHTTPRequestHandler normalizes leading //; inspect the original
            # target as well so authority-form input cannot become a route.
            raw = self.requestline.split()[1]
            target = urlsplit(raw)
            if (not raw.startswith("/") or raw.startswith("//") or "\\" in raw
                    or target.scheme or target.netloc or target.fragment):
                raise ValueError("Use an origin-form control request")
            return target
        except (ValueError, IndexError):
            self.reply(400, {"message": "Invalid control request target"})
            self.close_connection = True
            return None

    def do_GET(self):
        if not self.context_ok():
            return
        parsed = self.request_target()
        if parsed is None:
            return
        if parsed.path == "/api/challenge":
            try:
                client = parse_qs(parsed.query, max_num_fields=1).get("client", [""])[0]
            except ValueError:
                client = ""
            if not valid_token(client):
                self.reply(400, {"message": "A fresh launcher challenge is required"})
                return
            self.reply(200, self.server.new_challenge(client))
            return
        if parsed.path.startswith("/api/"):
            session = self.require_session()
            if session is None:
                return
            try:
                if parsed.path == "/api/status":
                    data = {**self.server.application.status(), "csrf_token": session["csrf"]}
                elif parsed.path == "/api/activity":
                    data = self.server.application.activity()
                elif parsed.path in ("/api/overview", "/api/learning"):
                    if parsed.query:
                        raise ValueError("This summary takes no options.")
                    data = (self.server.application.overview() if parsed.path == "/api/overview"
                            else self.server.application.learning())
                elif parsed.path == "/api/intelligence":
                    values = parse_qs(parsed.query, max_num_fields=1)
                    if set(values) - {"hours"}:
                        raise ValueError("Choose the last hour, day, or seven days.")
                    data = self.server.application.intelligence(int(values.get("hours", ["24"])[0]))
                elif parsed.path == "/api/performance":
                    if parsed.query:
                        raise ValueError("Performance uses the current guard and the last hour.")
                    data = self.server.application.performance()
                elif parsed.path == "/api/evaluations":
                    if parsed.query:
                        raise ValueError("Evaluations take no options.")
                    data = self.server.application.evaluations()
                elif parsed.path == "/api/domain":
                    values = parse_qs(parsed.query, max_num_fields=2)
                    data = self.server.application.domain(values.get("host", [""])[0])
                elif parsed.path == "/api/connection":
                    values = parse_qs(parsed.query, max_num_fields=1, strict_parsing=True)
                    if set(values) != {"host"} or len(values["host"]) != 1:
                        raise ValueError("Choose one destination.")
                    data = self.server.application.connection(values["host"][0])
                else:
                    self.reply(404, {"message": "Unknown control"})
                    return
                self.reply(200, data)
            except ValueError as error:
                self.reply(400, {"message": str(error)[:240]})
            except Exception:
                self.reply(503, {"message": "A local protection service could not be read. Try again shortly."})
            return
        routes = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                  "/monitor.js": ("monitor.js", "text/javascript; charset=utf-8"),
                  "/fingerprint-lab.js": ("fingerprint-lab.js", "text/javascript; charset=utf-8"),
                  "/bugs.js": ("bugs.js", "text/javascript; charset=utf-8"),
                  "/marks.js": ("marks.js", "text/javascript; charset=utf-8"),
                  "/companies.js": ("companies.js", "text/javascript; charset=utf-8"),
                  "/workspace.css": ("workspace.css", "text/css; charset=utf-8"),
                  "/app.css": ("app.css", "text/css; charset=utf-8")}
        if parsed.path not in routes:
            self.reply(404, {"message": "Not found"})
            return
        filename, mime = routes[parsed.path]
        try:
            self.reply(200, (self.server.static / filename).read_bytes(), mime=mime)
        except OSError:
            self.reply(503, {"message": "The local dashboard is not ready"})

    def read_body(self):
        if "Transfer-Encoding" in self.headers:
            raise ValueError("Streaming control requests are not supported")
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                or len(lengths[0]) > 10):
            raise ValueError("Send one unambiguous control request size")
        length = int(lengths[0])
        if length > MAX_BODY:
            raise ValueError("The control request is too large or has no size")
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            raise ValueError("Send a JSON control request")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete control request")
        value = bounded_json_loads(body, limit=MAX_BODY, depth_limit=16)
        if not isinstance(value, dict):
            raise ValueError("Invalid control request")
        return value

    def do_POST(self):
        if not self.context_ok(post=True):
            self.close_connection = True
            return
        target = self.request_target()
        if target is None:
            return
        path = target.path
        try:
            data = self.read_body()
        except (ValueError, OSError):
            self.reply(400, {"message": "Invalid or oversized control request"})
            self.close_connection = True
            return
        if path == "/api/bootstrap":
            nonce, client, proof = data.get("challenge"), data.get("client"), data.get("proof")
            if (self.headers.get("X-Mac-Guard") != "1" or not valid_token(nonce) or not valid_token(client)
                    or not isinstance(proof, str) or len(proof) != 64 or not proof.isascii()
                    or not self.server.consume_challenge(nonce, client, proof)):
                self.reply(401, {"message": "Open the Mac Protection launcher to connect locally"})
                return
            self.reply(200, {"token": self.server.new_bootstrap()})
            return
        if path == "/api/session":
            token = data.get("token")
            if (self.headers.get("X-Mac-Guard") != "1" or not valid_token(token)
                    or not self.server.consume_bootstrap(token)):
                self.reply(401, {"message": "Open the Mac Protection launcher to sign in locally"})
                return
            key = self.server.new_session()
            self.reply(200, {"message": "Connected to this Mac", "session_token": key})
            return
        if path != "/api/action":
            self.reply(404, {"message": "Unknown control"})
            return
        if self.require_session(csrf=True) is None:
            return
        try:
            result = self.server.application.action(data)
            self.reply(200, result)
        except ValueError as error:
            self.reply(400, {"message": str(error)[:240]})
        except PermissionError:
            self.reply(403, {"message": "That exception would weaken malware or local protection"})
        except Exception:
            self.reply(503, {"message": "The change could not be saved. Protection remains unchanged."})


def installed():
    result = subprocess.run(["/bin/launchctl", "print", f"gui/{os.getuid()}/{LABEL}"],
                            capture_output=True, timeout=5)
    return result.returncode == 0


def install():
    installation_token()
    if not PYTHON.is_file():
        raise RuntimeError("The existing protection runtime is not available")
    AGENT.parent.mkdir(exist_ok=True)
    if AGENT.exists() and AGENT.is_symlink():
        raise RuntimeError("Refusing an unexpected launcher link")
    definition = {"Label": LABEL,
                  "ProgramArguments": [str(PYTHON), "-B", str(Path(__file__).resolve()), "serve"],
                  "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 15,
                  # User controls must answer while background work is busy.
                  # Scanner jobs keep their separate resource gate.
                  "ProcessType": "Interactive", "Umask": 0o077,
                  "StandardOutPath": "/dev/null", "StandardErrorPath": "/dev/null"}
    if installed():
        from installer import stop_for_reload
        stop_for_reload(f"gui/{os.getuid()}", LABEL)
    private_write(AGENT, plistlib.dumps(definition))
    subprocess.run(["/bin/launchctl", "bootstrap", f"gui/{os.getuid()}", str(AGENT)], check=True, timeout=10)


def request_bootstrap(port, key, connection_factory=http.client.HTTPConnection):
    """Verify the local service before sharing a one-use client proof."""
    connection = connection_factory("127.0.0.1", port, timeout=2)
    try:
        origin = f"http://127.0.0.1:{port}"
        client = secrets.token_urlsafe(32)
        connection.request("GET", "/api/challenge?client=" + client)
        response = connection.getresponse()
        challenge = json.loads(response.read(4096))
        nonce, proof = challenge.get("challenge"), challenge.get("proof")
        if (response.status != 200 or not valid_token(nonce)
                or not isinstance(proof, str) or len(proof) != 64 or not proof.isascii()):
            raise RuntimeError("The local service did not prove its identity")
        expected = launcher_proof(key, "server", origin, client, nonce)
        if not hmac.compare_digest(proof, expected):
            raise RuntimeError("The local service did not prove its identity")
        client_proof = launcher_proof(key, "client", origin, client, nonce)
        connection.request("POST", "/api/bootstrap", json.dumps({"challenge": nonce, "client": client, "proof": client_proof}), headers={
            "Origin": origin, "Content-Type": "application/json", "X-Mac-Guard": "1",
        })
        response = connection.getresponse()
        body = json.loads(response.read(1024))
        if response.status != 200 or not valid_token(body.get("token")):
            raise RuntimeError("The local dashboard could not be authenticated")
        return body["token"]
    except (ValueError, AttributeError):
        raise RuntimeError("The local service did not return a valid identity") from None
    finally:
        connection.close()


def open_dashboard():
    token = installation_token()
    if not installed():
        install()
    # Keep the persistent key out of command arguments, browser URLs and history.
    # The browser receives a one-use, 60-second bootstrap fragment instead.
    nonce = None
    for attempt in range(20):
        try:
            nonce = request_bootstrap(PORT, token)
            break
        except (OSError, http.client.HTTPException):
            time.sleep(.25)
    if nonce is None:
        raise RuntimeError("The local dashboard has not started")
    subprocess.run(["/usr/bin/open", "-g", "-a", "Google Chrome", f"http://127.0.0.1:{PORT}/#{nonce}"],
                   check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("serve", "install", "open"))
    args = parser.parse_args()
    if args.action == "serve":
        from dashboard_core import Application
        with ProtectionServer(Application(), installation_token()) as server:
            server.serve_forever(poll_interval=0.5)
    elif args.action == "install":
        install()
    else:
        open_dashboard()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("Mac Protection could not start. Check local disk space and the protection installation.") from None
