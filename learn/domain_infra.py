"""Infrastructure features for the domain learner: resolved addresses, CNAME chain and ASN of each host, and how
many of a host's infrastructure neighbours the lists already name (Blocklist-Forecast, reduced to one Mac's view).

Optional lookups run in one cached, rate-limited batch at night, never per request. External resolution is off by
default: each disclosed name needs explicit exact-host consent, and local/private evidence always takes priority.
The resolver is configurable; public suffix membership is never permission to disclose a name. Standard library only.
"""
from __future__ import annotations

import bisect
import gzip
import http.client
import ipaddress
import json
import random
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

DOH_URL = "https://cloudflare-dns.com/dns-query"
QTYPE_A, QTYPE_CNAME, QTYPE_AAAA = 1, 5, 28
MAX_AGE = 7 * 86400.0
MAX_POLICY_BYTES = 1_048_576
DNS_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
PRIVATE_LABELS = frozenset({"local", "localhost", "localdomain", "internal", "intranet", "corp", "lan", "home", "private"})
SPECIAL_SUFFIXES = frozenset({"arpa", "onion", "invalid", "test", "example"})


def _dns_name(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("DNS name must be text")
    name = value.lower().rstrip(".")
    if not DNS_NAME.fullmatch(name) or re.fullmatch(r"[0-9.]+", name):
        raise ValueError("Expected an exact DNS hostname without ports or wildcards")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("IP literals cannot be enriched")


def non_public_ip(value: str) -> bool:
    """Only numeric evidence: never perform a DNS lookup to decide whether a lookup is safe."""
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return False
    return not address.is_global or address.is_multicast


def _resolver_parts(url: str):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("Invalid enrichment resolver URL")
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid enrichment resolver port") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or (port is not None and not 1 <= port <= 65535)
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        raise ValueError("Enrichment resolver requires HTTPS without credentials or a fragment")
    return parsed


@dataclass(frozen=True)
class EnrichmentPolicy:
    enabled: bool = False
    resolver_url: str = DOH_URL
    allow_hosts: frozenset[str] = field(default_factory=frozenset)
    exclude_suffixes: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self):
        if type(self.enabled) is not bool:
            raise ValueError("Enrichment enabled must be a boolean")
        _resolver_parts(self.resolver_url)
        for name in ("allow_hosts", "exclude_suffixes"):
            values = getattr(self, name)
            if not isinstance(values, (list, tuple, set, frozenset)):
                raise ValueError("Enrichment host policies must be lists")
            normalized = set()
            for value in values:
                # Single-label corporate suffixes are useful; allowed hosts must be fully qualified.
                if name == "exclude_suffixes" and isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9-]+", value):
                    normalized.add(value.lower())
                else:
                    normalized.add(_dns_name(value))
            object.__setattr__(self, name, frozenset(normalized))

    def private_namespace(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        labels = host.split(".")
        return (bool(set(labels) & PRIVATE_LABELS) or labels[-1] in SPECIAL_SUFFIXES
                or any(host == suffix or host.endswith("." + suffix) for suffix in self.exclude_suffixes))


def load_enrichment_policy(path: Path) -> EnrichmentPolicy:
    """An absent policy means no external resolution; malformed policy never enables it."""
    try:
        with Path(path).open("rb") as source:
            data = source.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        return EnrichmentPolicy()
    if len(data) > MAX_POLICY_BYTES:
        raise ValueError("Enrichment policy is too large")
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("Invalid enrichment policy JSON") from None
    keys = {"enabled", "resolver_url", "allow_hosts", "exclude_suffixes"}
    if not isinstance(value, dict) or set(value) - keys:
        raise ValueError("Invalid enrichment policy fields")
    return EnrichmentPolicy(**value)


# ---------------------------------------------------------------- DNS wire format (RFC 1035) for DoH (RFC 8484)

def build_query(name: str, qtype: int = QTYPE_A, qid: int | None = None) -> bytes:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")) + b"\0"
    return header + qname + struct.pack("!HH", qtype, 1)


def _read_name(msg: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    jumped = False
    end = off
    while True:
        if off >= len(msg) or depth > 20:
            raise ValueError("bad name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            off, jumped, depth = ptr, True, depth + 1
            continue
        if n == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace").lower())
        off += 1 + n
    return ".".join(labels), end


def parse_response(msg: bytes) -> dict:
    """rcode, CNAME chain (in answer order) and addresses from a DNS response."""
    if len(msg) < 12:
        raise ValueError("short message")
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    cnames, ips = [], []
    for _ in range(an):
        _, off = _read_name(msg, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if rtype == QTYPE_CNAME:
            target, _ = _read_name(msg, off)
            cnames.append(target)
        elif rtype == QTYPE_A and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == QTYPE_AAAA and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
        off += rdlen
    return {"rcode": flags & 0xF, "cnames": cnames, "ips": ips}


_local = threading.local()


def _connection(url: str, timeout: float) -> http.client.HTTPSConnection:
    """One kept-alive HTTPS connection per thread (through the system or environment proxy when one is set): a new
    TLS session per lookup would cost far more than the lookup."""
    parsed = _resolver_parts(url)
    host, port = parsed.hostname, parsed.port or 443
    proxy = urllib.request.getproxies().get("https")
    key = (url, timeout, proxy)
    conn = getattr(_local, "conn", None)
    if conn is not None and getattr(_local, "conn_key", None) != key:
        conn.close()
        conn = None
    if conn is None:
        ctx = ssl.create_default_context()
        if proxy:
            p = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
            conn = http.client.HTTPSConnection(p.hostname, p.port or 8080, timeout=timeout, context=ctx)
            conn.set_tunnel(host, port)
        else:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        _local.conn = conn
        _local.conn_key = key
    return conn


def doh_lookup(name: str, qtype: int = QTYPE_A, url: str = DOH_URL, timeout: float = 8.0) -> dict:
    body = build_query(name, qtype, 0)
    parsed = _resolver_parts(url)
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/dns-query", parsed.query, ""))
    for attempt in (0, 1):
        conn = _connection(url, timeout)
        try:
            conn.request("POST", path, body, {"Content-Type": "application/dns-message",
                                              "Accept": "application/dns-message"})
            resp = conn.getresponse()
            data = resp.read()
            if resp.status != 200:
                raise OSError(f"DoH HTTP {resp.status}")
            return parse_response(data)
        except (http.client.HTTPException, OSError):
            conn.close()
            _local.conn = None
            if attempt:
                raise
    raise OSError("unreachable")


class RateLimiter:
    def __init__(self, per_second: float):
        self.interval = 1.0 / per_second
        self.lock = threading.Lock()
        self.next = time.monotonic()

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            delay = self.next - now
            self.next = max(now, self.next) + self.interval
        if delay > 0:
            time.sleep(delay)


def resolve_batch(side, hosts: Iterable[str], *, policy: EnrichmentPolicy | None = None,
                  local_hosts: dict | None = None, per_second: float = 15.0, workers: int = 6, max_age: float = MAX_AGE,
                  lookup: Callable[[str], dict] | None = None, now: float | None = None, limit: int | None = None,
                  log=print) -> dict:
    """Resolve only explicitly permitted hosts, excluding private evidence before any network operation.

    A cached public answer cannot establish that a name is safe to disclose: split DNS can return different answers.
    The operator must name every eligible host, and exclusions win over that consent. Local resolution is never used
    as a preflight because the system resolver may itself forward a private name to an external service.
    """
    policy = policy or EnrichmentPolicy()
    requested = list(dict.fromkeys(hosts))
    if not policy.enabled:
        return {"asked": 0, "errors": 0, "cached": 0, "excluded": len(requested), "disabled": True, "seconds": 0.0}
    now = time.time() if now is None else now
    fresh, private = set(), set()
    for host, ts, cnames, ips in side.execute("SELECT host, resolved, cnames, ips FROM infra"):
        try:
            addresses, aliases = json.loads(ips or "[]"), json.loads(cnames or "[]")
            unsafe = (not isinstance(addresses, list) or not isinstance(aliases, list)
                      or any(non_public_ip(ip) for ip in addresses)
                      or any(not isinstance(c, str) or policy.private_namespace(c) for c in aliases))
        except (ValueError, TypeError):
            unsafe = True
        if unsafe:
            private.add(host)
        if now - ts < max_age:
            fresh.add(host)
    private.update(h for h, rec in (local_hosts or {}).items() if rec.get("private_destination"))
    # Persisted local evidence survives ledger/observation retention and a subsequent public DNS answer.
    private.update(h for (h,) in side.execute("SELECT host FROM private_destinations"))
    eligible = []
    for raw in requested:
        try:
            host = _dns_name(raw)
        except ValueError:
            continue
        if host in policy.allow_hosts and not policy.private_namespace(host) and host not in private:
            eligible.append(host)
    eligible = list(dict.fromkeys(eligible))
    todo = [h for h in eligible if h not in fresh]
    if limit is not None:
        todo = todo[:max(0, limit)]
    limiter = RateLimiter(per_second)
    batch: list[tuple] = []
    errors = 0

    def one(host: str):
        limiter.wait()
        try:
            r = lookup(host) if lookup is not None else doh_lookup(host, url=policy.resolver_url)
        except Exception:  # noqa: BLE001 - one failed name must not stop the batch; it is retried next night
            return None
        return (host, time.time(), r["rcode"], json.dumps(r["cnames"]), json.dumps(r["ips"]), policy.resolver_url)

    def flush():  # SQLite writes stay on the calling thread
        with side:
            side.executemany("INSERT OR REPLACE INTO infra(host, resolved, rcode, cnames, ips, via) VALUES(?,?,?,?,?,?)",
                             batch)
        batch.clear()

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, row in enumerate(pool.map(one, todo), 1):
            if row is None:
                errors += 1
            else:
                batch.append(row)
            if len(batch) >= 500:
                flush()
            if log and i % 5000 == 0:
                log(f"resolved {i}/{len(todo)} in {time.monotonic() - started:.0f}s")
    flush()
    return {"asked": len(todo), "errors": errors, "cached": len(set(eligible) & fresh),
            "excluded": len(requested) - len(eligible), "disabled": False,
            "seconds": round(time.monotonic() - started, 1)}


def load_infra(side) -> dict[str, dict]:
    out = {}
    for host, rcode, cnames, ips in side.execute("SELECT host, rcode, cnames, ips FROM infra"):
        out[host] = {"rcode": rcode, "cnames": json.loads(cnames or "[]"), "ips": json.loads(ips or "[]")}
    return out


# ---------------------------------------------------------------- ASN (iptoasn.com ip2asn-combined, PDDL)

class AsnDb:
    """IP -> (ASN, description) from ip2asn-combined.tsv.gz, by binary search over range starts."""

    def __init__(self, path: Path | None):
        self.starts: list[int] = []
        self.rows: list[tuple[int, int, str]] = []  # (end, asn, description)
        if not path or not Path(path).exists():
            return
        with gzip.open(path, "rt", errors="replace") as handle:
            pairs = []
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                try:
                    start = int(ipaddress.ip_address(parts[0]))
                    end = int(ipaddress.ip_address(parts[1]))
                    asn = int(parts[2])
                except ValueError:
                    continue
                # v6 ranges are offset so they never collide with v4 integers
                if ":" in parts[0]:
                    start, end = start + (1 << 32), end + (1 << 32)
                pairs.append((start, end, asn, parts[4][:60]))
        pairs.sort()
        self.starts = [p[0] for p in pairs]
        self.rows = [(p[1], p[2], p[3]) for p in pairs]

    def lookup(self, ip: str) -> tuple[int, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return 0, ""
        key = int(addr) + ((1 << 32) if addr.version == 6 else 0)
        i = bisect.bisect_right(self.starts, key) - 1
        if i >= 0 and key <= self.rows[i][0]:
            return self.rows[i][1], self.rows[i][2]
        return 0, ""


def net_of(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{ip}/{24 if addr.version == 4 else 48}", strict=False))


NULL_IPS = frozenset({"0.0.0.0", "::", "127.0.0.1", "::1"})


def neighbour_features(hosts: Iterable[str], infra: dict, asn: AsnDb, registrable: Callable[[str], str],
                       labels: dict[str, dict], cname_listed: Callable[[str], dict]) -> dict[str, dict]:
    """Per host: resolution shape (rcode, address count, CNAME depth and cross-owner CNAME), ASN, and for each head
    the share of infrastructure neighbours the lists name, through a shared address, /24 (/48), ASN or CNAME target
    owner. Neighbours under the host's own registrable domain are left out (that is the same-owner sibling signal,
    kept separate). labels: host -> {"tracker": 0/1, "malware": 0/1} for the hosts whose labels are known."""
    hosts = list(hosts)
    by_ip: dict[str, set] = {}
    by_net: dict[str, set] = {}
    by_asn: dict[int, set] = {}
    by_cname: dict[str, set] = {}
    meta: dict[str, dict] = {}
    for h in hosts:
        r = infra.get(h)
        if not r:
            continue
        ips = [ip for ip in r["ips"] if ip not in NULL_IPS]
        asns = {asn.lookup(ip)[0] for ip in ips} - {0}
        reg = registrable(h)
        cregs = {registrable(c) for c in r["cnames"]} - {reg}
        meta[h] = {"ips": set(ips), "nets": {net_of(ip) for ip in ips} - {""}, "asns": asns, "cregs": cregs, "reg": reg}
        for ip in ips:
            by_ip.setdefault(ip, set()).add(h)
        for n in meta[h]["nets"]:
            by_net.setdefault(n, set()).add(h)
        for a in asns:
            by_asn.setdefault(a, set()).add(h)
        for c in cregs:
            by_cname.setdefault(c, set()).add(h)

    # Per group: hosts, labelled hosts and positives, overall and per registrable domain, so a host's share is
    # computed from counts instead of walking every peer (one CDN address can front thousands of names).
    def tally(groups: dict) -> dict:
        agg = {}
        for key, members in groups.items():
            total = {"n": 0, "known": 0, "tracker": 0, "malware": 0}
            per_reg: dict[str, dict] = {}
            for p in members:
                lab = labels.get(p)
                for bucket in (total, per_reg.setdefault(meta[p]["reg"], {"n": 0, "known": 0, "tracker": 0, "malware": 0})):
                    bucket["n"] += 1
                    if lab is not None:
                        bucket["known"] += 1
                        bucket["tracker"] += lab["tracker"]
                        bucket["malware"] += lab["malware"]
            agg[key] = (total, per_reg)
        return agg

    tallies = {name: tally(groups) for name, groups in (("ip", by_ip), ("net", by_net), ("asn", by_asn),
                                                         ("cname", by_cname))}
    empty = {"n": 0, "known": 0, "tracker": 0, "malware": 0}

    def share(h: str, name: str, keys: set, head: str) -> tuple[float, int]:
        """Share of listed hosts among the labelled neighbours outside h's own registrable domain (a neighbour on
        several of h's keys counts once per key)."""
        reg = meta[h]["reg"]
        n = known = pos = 0
        for k in keys:
            total, per_reg = tallies[name].get(k, (empty, {}))
            own = per_reg.get(reg, empty)
            n += total["n"] - own["n"]
            known += total["known"] - own["known"]
            pos += total[head] - own[head]
        return (pos / known if known else float("nan")), n

    out: dict[str, dict] = {}
    for h in hosts:
        r = infra.get(h)
        if not r:
            out[h] = {"resolved": 0}
            continue
        m = meta[h]
        f = {"resolved": 1, "rcode": r["rcode"], "n_ips": len(m["ips"]), "cname_depth": len(r["cnames"]),
             "cname_cross": int(bool(m["cregs"])), "asn": min(m["asns"]) if m["asns"] else 0,
             "sinkholed": int(any(ip in NULL_IPS for ip in r["ips"]))}
        for head in ("tracker", "malware"):
            for name, keys in (("ip", m["ips"]), ("net", m["nets"]), ("asn", m["asns"]), ("cname", m["cregs"])):
                s, n = share(h, name, keys, head)
                f[f"{name}_listed_{head}"] = s
                if head == "tracker":
                    f[f"{name}_peers"] = n
            hop = cname_listed(h)
            f[f"cname_hop_listed_{head}"] = hop.get(head, 0)
        out[h] = f
    return out
