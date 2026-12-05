#!/usr/bin/env python3
"""Opt-in, loopback-only service-record qualification for dnscrypt-proxy."""

import argparse
import base64
from collections import Counter
from contextlib import contextmanager
import datetime
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import random
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID

ZONE = "guard-lab.test"
RESOLVER = f"resolver.{ZONE}"
ALLOWED = f"allowed.{ZONE}"
DENIED = f"denied.{ZONE}"
EXCEPTION = f"exception.{ZONE}"
RELOAD = f"reload.{ZONE}"
SERVICE = f"service.{ZONE}"
A, AAAA, CNAME, HINFO, SVCB, HTTPS = 1, 28, 5, 13, 64, 65
TYPES = (A, AAAA, SVCB, HTTPS)
BINDINGS = (SVCB, HTTPS)
ADDRESSES = {A: socket.inet_aton("192.0.2.1"), AAAA: socket.inet_pton(socket.AF_INET6, "2001:db8::1")}
ALIASES = {
    f"alias.{ZONE}": (DENIED, (A, AAAA)),
    f"svcb-alias.{ZONE}": (DENIED, (SVCB,)),
    f"https-alias.{ZONE}": (DENIED, (HTTPS,)),
    f"reload-alias.{ZONE}": (RELOAD, (A, AAAA)),
    f"reload-svcb.{ZONE}": (RELOAD, (SVCB,)),
    f"reload-https.{ZONE}": (RELOAD, (HTTPS,)),
    f"fresh-alias.{ZONE}": (RELOAD, (A, AAAA)),
    f"fresh-svcb.{ZONE}": (RELOAD, (SVCB,)),
    f"fresh-https.{ZONE}": (RELOAD, (HTTPS,)),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def lp(value):
    if isinstance(value, str):
        value = value.encode("ascii")
    return bytes([len(value)]) + value


def vector(value):
    return struct.pack("!H", len(value)) + value


def encode_name(name):
    return b"".join(lp(label) for label in name.split(".") if label) + b"\x00"


def read_name(data, pos):
    labels = []
    end = None
    for _ in range(128):
        n = data[pos]
        if n == 0:
            return ".".join(labels), end if end is not None else pos + 1
        if n & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((n & 0x3F) << 8) | data[pos + 1]
        else:
            pos += 1
            labels.append(data[pos:pos+n].decode("ascii"))
            pos += n
    raise ValueError("DNS name too long")


def ech_metadata():
    # One synthetic X25519/HKDF-SHA256/AES-128-GCM ECHConfigList (RFC 9849).
    # The fixture checks DNS record preservation, not a TLS handshake.
    public = x25519.X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    config = b"\x01" + struct.pack("!H", 0x0020) + vector(public)
    config += vector(struct.pack("!HH", 0x0001, 0x0001)) + b"\x00" + lp(RESOLVER) + vector(b"")
    return vector(struct.pack("!H", 0xFE0D) + vector(config))


ECH = ech_metadata()


def service_record(priority, target):
    data = struct.pack("!H", priority) + encode_name(target)
    if priority:
        data += struct.pack("!H", 1) + vector(lp("h2"))  # ALPN
        data += struct.pack("!H", 4) + vector(ADDRESSES[A])  # ipv4hint
        data += struct.pack("!H", 5) + vector(ECH)
    return data


def expected_answers(name, kind):
    if name in {ALLOWED, DENIED, EXCEPTION, RELOAD}:
        data = ADDRESSES[kind] if kind in ADDRESSES else service_record(1, "")
        return ((name, kind, data),)
    if name == SERVICE and kind in BINDINGS:
        return ((name, kind, service_record(1, DENIED)),)
    if name in ALIASES:
        target, kinds = ALIASES[name]
        if kind in kinds and kind in ADDRESSES:
            return ((name, CNAME, encode_name(target)), (target, kind, ADDRESSES[kind]))
        if kind in kinds and kind in BINDINGS:
            return ((name, kind, service_record(0, target)),)
    return ()


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("dns", [""])[0]
        self.send_dns(base64.urlsafe_b64decode(q + "=" * ((4 - len(q) % 4) % 4)))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= 65535:
            self.send_error(400)
            return
        self.send_dns(self.rfile.read(length))

    def send_dns(self, query):
        try:
            name, end = read_name(query, 12)
            kind, _ = struct.unpack_from("!HH", query, end)
            records = expected_answers(name, kind) if kind in TYPES else ()
            with self.server.count_lock:
                self.server.counts[(name, kind)] += 1
            # Unknown fixture names get NXDOMAIN; startup root queries get NODATA.
            flags = 0x8180 if records or not name else 0x8183
            header = struct.pack("!HHHHH", flags, 1, len(records), 0, 0)
            answers = b"".join(encode_name(owner) + struct.pack("!HHI", typ, 1, 60) + vector(data)
                               for owner, typ, data in records)
            data = query[:2] + header + query[12:end+4] + answers
        except (ValueError, IndexError, struct.error):
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def make_certificate(directory):
    cert, keyfile = directory / "cert.pem", directory / "key.pem"
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, RESOLVER)])
    certificate = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(RESOLVER)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    keyfile.touch(mode=0o600, exist_ok=False)
    keyfile.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return cert, keyfile


@contextmanager
def authority(directory):
    cert, keyfile = make_certificate(directory)
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.counts = Counter()
    server.count_lock = threading.Lock()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, keyfile)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, cert
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def ask(port, name, kind, timeout=2):
    msg_id = 123
    query = struct.pack("!HHHHHH", msg_id, 0x0100, 1, 0, 0, 0)
    query += encode_name(name) + struct.pack("!HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.connect(("127.0.0.1", port))
        start = time.perf_counter_ns()
        client.send(query)
        response = client.recv(65535)
        ms = (time.perf_counter_ns() - start) / 1e6
    reply_id, flags, questions, count, _, _ = struct.unpack_from("!HHHHHH", response)
    require(reply_id == msg_id and questions == 1 and flags & 0x8000, "invalid DNS response")
    reply_name, pos = read_name(response, 12)
    require(reply_name == name and struct.unpack_from("!HH", response, pos) == (kind, 1), "wrong question")
    pos += 4
    records = []
    for _ in range(count):
        owner, pos = read_name(response, pos)
        typ, cls, _, size = struct.unpack_from("!HHIH", response, pos)
        pos += 10
        require(cls == 1 and pos + size <= len(response), "invalid answer")
        data = response[pos:pos+size]
        # Normalize compressed names before comparing canonical record data.
        if typ == CNAME:
            target, _ = read_name(response, pos)
            data = encode_name(target)
        elif typ in BINDINGS:
            target, next_pos = read_name(response, pos + 2)
            data = data[:2] + encode_name(target) + response[next_pos:pos+size]
        records.append((owner, typ, data))
        pos += size
    return flags, tuple(records), ms


def usable(answer, name, kind):
    flags, records, _ = answer
    return flags & 15 == 0 and records == expected_answers(name, kind)


def denied(answer, name, kind):
    flags, records, _ = answer
    if flags & 15 or flags & 0x20:
        return False
    if kind in ADDRESSES:
        return records == ((name, kind, bytes(len(ADDRESSES[kind]))),)
    return len(records) == 1 and records[0][:2] == (name, HINFO)


@contextmanager
def resolver(binary, directory, upstream, cert, denied_names):
    directory.mkdir()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    stamp = b"\x02" + struct.pack("<Q", 0) + lp("127.0.0.1") + b"\x00"
    stamp += lp(f"{RESOLVER}:{upstream}") + lp("/dns-query")
    stamp = "sdns://" + base64.urlsafe_b64encode(stamp).decode().rstrip("=")
    blocked, allowed = directory / "blocked.txt", directory / "allowed.txt"
    blocked.write_text("".join(name + "\n" for name in denied_names) or "# empty policy\n")
    allowed.write_text(EXCEPTION + "\n")
    config = directory / "config.toml"
    config.write_text(f"""listen_addresses = ['127.0.0.1:{port}']
server_names = ['fixture']
doh_servers = true
dnscrypt_servers = false
require_dnssec = false
require_nolog = false
require_nofilter = false
netprobe_timeout = 0
ignore_system_dns = true
block_unqualified = false
block_undelegated = false
bootstrap_resolvers = []
timeout = 1000
cache = true
cache_size = 8192
cache_min_ttl = 60
cache_max_ttl = 3600
cache_neg_min_ttl = 30
cache_neg_max_ttl = 600
enable_hot_reload = true
blocked_query_response = 'a:0.0.0.0,aaaa:::'
[static.'fixture']
stamp = '{stamp}'
[blocked_names]
blocked_names_file = {json.dumps(str(blocked))}
[allowed_names]
allowed_names_file = {json.dumps(str(allowed))}
""")
    env = {key: value for key, value in os.environ.items()
           if key.lower() not in {"http_proxy", "https_proxy", "all_proxy"}}
    env["SSL_CERT_FILE"] = str(cert)
    with tempfile.TemporaryFile(dir=directory) as log:
        proc = subprocess.Popen([binary, "-config", str(config)], env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    if usable(ask(port, ALLOWED, A, timeout=0.5), ALLOWED, A):
                        break
                except (TimeoutError, ConnectionRefusedError):
                    time.sleep(0.2)
            else:
                log.seek(0, os.SEEK_END)
                log.seek(max(0, log.tell() - 2000))
                raise RuntimeError("temporary resolver did not start:\n" + log.read().decode(errors="replace"))
            yield port, blocked
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def count(server, case):
    with server.count_lock:
        return server.counts[case]


def alias_cases(target):
    return [(name, kind) for name, (destination, kinds) in ALIASES.items()
            if destination == target for kind in kinds]


def validate_pair(server, baseline, candidate):
    permitted = [(name, kind) for name in (ALLOWED, EXCEPTION) for kind in TYPES]
    direct = [(DENIED, kind) for kind in TYPES]
    aliases = alias_cases(DENIED)
    for name, kind in permitted:
        require(usable(ask(baseline, name, kind), name, kind), f"baseline control {name}/{kind}")
        require(usable(ask(candidate, name, kind), name, kind), f"protected control {name}/{kind}")
    for case in direct + aliases:
        name, kind = case
        require(usable(ask(baseline, name, kind), name, kind), f"baseline denied case {name}/{kind}")
        before = count(server, case)
        require(denied(ask(candidate, name, kind), name, kind), f"denial failed {name}/{kind}")
        expected_upstream = 0 if case in direct else 1
        require(count(server, case) - before == expected_upstream, f"unexpected upstream count {name}/{kind}")
    print("Known-deny address/alias/service-binding cases usable: baseline 8/8, protected 0/8.")
    print("Allowed names and explicit exception: 8/8 usable in both, including intact ECH metadata.")
    print("Protected upstream contacts: 0/4 requested-name denials; 4/4 alias decisions after resolution.")
    for kind in BINDINGS:
        require(usable(ask(baseline, SERVICE, kind), SERVICE, kind), "baseline ServiceMode control")
        require(usable(ask(candidate, SERVICE, kind), SERVICE, kind), "protected ServiceMode observation changed")
    print("ServiceMode shared-target observations: 2/2 bindings preserved in both; logical-origin coverage unqualified.")


def timing(server, baseline, candidate, rounds):
    cases = [(ALLOWED, kind) for kind in TYPES]
    before = sum(count(server, case) for case in cases)
    rng = random.Random(1204)
    pairs = []
    for i in range(rounds):
        results = {}
        arms = (baseline, candidate) if i % 2 == 0 else (candidate, baseline)
        for arm in arms:
            times = []
            for name, kind in cases:
                answer = ask(arm, name, kind)
                require(usable(answer, name, kind), f"timing control {name}/{kind}")
                times.append(answer[2])
            results[arm] = statistics.median(times)
        pairs.append((results[baseline], results[candidate]))
    deltas = [right - left for left, right in pairs]
    boot = sorted(statistics.median(rng.choices(deltas, k=len(deltas))) for _ in range(4000))
    extra = sum(count(server, case) for case in cases) - before
    print(f"Warm permitted lookup, {rounds} interleaved pairs of four types (ms): "
          f"baseline {statistics.median(left for left, _ in pairs):.3f}, "
          f"protected {statistics.median(right for _, right in pairs):.3f}, "
          f"paired median delta {statistics.median(deltas):+.3f}, "
          f"95% bootstrap CI [{boot[100]:+.3f}, {boot[3899]:+.3f}].")
    print(f"Upstream requests during warm timing: {extra}/{rounds * len(cases) * 2}.")


def check_reload(server, candidate, blocked):
    fresh = [case for case in alias_cases(RELOAD) if case[0].startswith("fresh-")]
    warm = [case for case in alias_cases(RELOAD) if case not in fresh]
    cases = [(RELOAD, kind) for kind in TYPES] + warm
    for name, kind in cases:
        require(usable(ask(candidate, name, kind), name, kind), f"initial reload control {name}/{kind}")
    before = sum(count(server, case) for case in cases)
    for name, kind in cases:
        require(usable(ask(candidate, name, kind), name, kind), f"warm reload control {name}/{kind}")
    require(sum(count(server, case) for case in cases) == before, "reload controls did not use cache")
    original_policy = blocked.read_text()
    replacement = blocked.with_suffix(".new")
    replacement.write_text(original_policy + RELOAD + "\n")
    replacement.replace(blocked)
    start = time.monotonic()
    while time.monotonic() - start < 30:
        if denied(ask(candidate, RELOAD, A), RELOAD, A):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("hot-reloaded requested name did not become denied")
    elapsed = time.monotonic() - start
    passed = set()
    for case in cases:
        before = count(server, case)
        answer = ask(candidate, *case)
        if denied(answer, *case):
            passed.add(case)
        else:
            require(case in warm and usable(answer, *case) and count(server, case) == before,
                    f"unqualified reload response {case}")
    for case in fresh:
        require(denied(ask(candidate, *case), *case), f"cold alias after reload {case}")
    covered = len(passed.intersection(warm))
    print(f"Hot reload recognized after {elapsed:.2f}s: requested names 4/4 denied; "
          f"fresh aliases 4/4 denied; previously cached aliases {covered}/4 denied.")
    if covered < len(warm):
        print("Cache policy recheck qualification OPEN: cached service or alias answers retained.")

    # Verify the reverse transition too. A compatibility exception must restore
    # resolution on the selected synthetic name after the policy is relaxed.
    replacement.write_text(original_policy)
    replacement.replace(blocked)
    started = time.monotonic()
    while time.monotonic() - started < 30:
        if usable(ask(candidate, RELOAD, A), RELOAD, A):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("relaxed requested name did not become usable")
    restore_cases = [(RELOAD, kind) for kind in TYPES] + fresh
    restored = 0
    for case in restore_cases:
        answer = ask(candidate, *case)
        if usable(answer, *case):
            restored += 1
        else:
            require(denied(answer, *case), f"unqualified relaxed response {case}")
    print(f"Hot policy relaxation: {restored}/{len(restore_cases)} requested-name/fresh-alias cases usable.")
    if restored < len(restore_cases):
        print("Cache policy recheck qualification OPEN: stale denial after relaxation.")
    return cases, covered == len(warm) and restored == len(restore_cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualify-service-records", required=True, action="store_true",
                        help="Run isolated resolver processes against a synthetic HTTPS DNS origin.")
    parser.add_argument("--dnscrypt-proxy", default=shutil.which("dnscrypt-proxy"), help="Path to an installed binary.")
    parser.add_argument("--rounds", type=int, default=20, choices=range(2, 201), metavar="[2-200]")
    parser.add_argument("--require-cache-recheck", action="store_true",
                        help="Require policy changes to affect cached aliases; return nonzero if the gap persists.")
    parser.add_argument("--work-dir", type=Path, default=Path(__file__).resolve().parent,
                        help="Parent for an automatically removed private fixture directory.")
    args = parser.parse_args()
    if not args.dnscrypt_proxy:
        parser.error("dnscrypt-proxy is required")
    binary = str(Path(args.dnscrypt_proxy).resolve())
    version = subprocess.check_output([binary, "-version"], text=True, timeout=5).strip()
    print(f"dnscrypt-proxy {version}; loopback DNS/HTTPS, synthetic test names only.")
    with tempfile.TemporaryDirectory(prefix=".dns-records-", dir=args.work_dir) as temp:
        root = Path(temp)
        with authority(root) as (server, cert):
            upstream = server.server_address[1]
            with resolver(binary, root / "baseline", upstream, cert, ()) as (baseline, _):
                with resolver(binary, root / "protected", upstream, cert, (DENIED, EXCEPTION)) as (candidate, blocked):
                    validate_pair(server, baseline, candidate)
                    timing(server, baseline, candidate, args.rounds)
                    cases, rechecked = check_reload(server, candidate, blocked)
            # An isolated fresh-cache reference qualifies the same changed policy
            # independently of the long-lived cache. No live process is restarted.
            with resolver(binary, root / "fresh-cache", upstream, cert, (DENIED, EXCEPTION, RELOAD)) as (fresh, _):
                for case in cases:
                    require(denied(ask(fresh, *case), *case), f"fresh-cache denial {case}")
                for name in (ALLOWED, EXCEPTION):
                    for kind in TYPES:
                        require(usable(ask(fresh, name, kind), name, kind), f"fresh-cache control {name}/{kind}")
                print("Fresh-cache reference: changed-policy denials 8/8; permitted controls 8/8.")
            if args.require_cache_recheck and not rechecked:
                raise SystemExit(1)


if __name__ == "__main__":
    main()
