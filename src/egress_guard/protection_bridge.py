"""Read the Mac guard's private refusal and protection receipts.

Paths come from the local installation, never from a browser message. The
learning-host registration provides the exact extension-origin boundary.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time

from .bounded_json import loads

STATES = frozenset({"FULL", "DEGRADED_PROXY", "DEGRADED_DNS", "FAIL_OPEN", "PAUSED", "UNKNOWN"})
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{1,63}")
MAX_LIFETIME = 120
MAX_STATE_BYTES = 4096
MAX_DECISION_BYTES = 4096


def _mac_state(name: str, env: str) -> Path:
    if sys.platform != "darwin":
        raise ValueError("Mac guard state is unavailable")
    return Path(os.environ.get(env, str(Path.home() / "Library/Application Support" / name))).expanduser()


def _private_dir(path: Path) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise ValueError("Guard state requires a private directory")
    return fd


def _read_state(directory: Path, leaf: str) -> dict:
    parent = _private_dir(directory)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError("Guard receipt must be a private regular file")
            raw = handle.read(MAX_STATE_BYTES + 1)
    finally:
        os.close(parent)
    return loads(raw, limit=MAX_STATE_BYTES, depth_limit=6)


def _mac_clock():
    """Compare both clocks and the current boot/wake epoch with the witness."""
    import ctypes

    class Timebase(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

    class Timeval(ctypes.Structure):
        _fields_ = [("sec", ctypes.c_long), ("usec", ctypes.c_int)]

    lib = ctypes.CDLL(None)
    lib.mach_timebase_info.argtypes = [ctypes.POINTER(Timebase)]
    lib.mach_absolute_time.restype = ctypes.c_uint64
    lib.mach_continuous_time.restype = ctypes.c_uint64
    lib.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                ctypes.c_void_p, ctypes.c_size_t]
    lib.sysctlbyname.restype = ctypes.c_int
    base = Timebase()
    if lib.mach_timebase_info(ctypes.byref(base)) != 0 or not base.denom:
        raise ValueError("Mac continuous clock unavailable")
    scale = base.numer / base.denom / 1_000_000_000

    def read_sysctl(name, value):
        size = ctypes.c_size_t(ctypes.sizeof(value))
        if lib.sysctlbyname(name, ctypes.byref(value), ctypes.byref(size), None, 0):
            raise ValueError("Mac boot/wake identity unavailable")

    boot, wake = ctypes.create_string_buffer(128), Timeval()
    read_sysctl(b"kern.bootsessionuuid", boot)
    read_sysctl(b"kern.waketime", wake)
    before = lib.mach_absolute_time()
    continuous = lib.mach_continuous_time() * scale
    after = lib.mach_absolute_time()
    offset = max(0.0, continuous - (before + after) * scale / 2)
    return time.time(), boot.value.decode("ascii"), f"{wake.sec}:{wake.usec}", continuous, offset


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _current_state(record, clock) -> dict:
    wall, boot, wake, continuous, offset = clock
    if (not isinstance(record, dict) or type(record.get("schema")) is not int or record["schema"] != 1
            or record.get("state") not in STATES or record.get("boot_id") != boot or record.get("wake_id") != wake):
        raise ValueError("Protection record identity mismatch")
    fields = [record.get(name) for name in ("observed_at", "expires_at", "observed_continuous_s",
                                           "expires_continuous_s", "sleep_offset_s")]
    if not all(_number(value) for value in fields):
        raise ValueError("Protection record has invalid times")
    observed, expires, observed_continuous, expires_continuous, recorded_offset = fields
    if (not observed <= wall < expires or not 0 < expires - observed <= MAX_LIFETIME
            or not observed_continuous <= continuous < expires_continuous
            or not 0 < expires_continuous - observed_continuous <= MAX_LIFETIME
            or abs((expires - observed) - (expires_continuous - observed_continuous)) > 0.001
            or abs((wall - observed) - (continuous - observed_continuous)) >= 0.5
            or abs(offset - recorded_offset) >= 0.1):
        raise ValueError("Protection record has expired or the clocks changed")
    if (record.get("availability") not in {"online", "offline", "vpn_blocked", "unknown"}
            or "requested" not in record or (record["requested"] is not None and type(record["requested"]) is not bool)):
        raise ValueError("Invalid protection evidence")
    layers = record.get("layers")
    if not isinstance(layers, dict):
        raise ValueError("Missing protection evidence")
    facts = []
    for layer in ("dns", "proxy"):
        entry = layers.get(layer)
        if not isinstance(entry, dict):
            raise ValueError("Missing layer evidence")
        for name in ("alive", "ready", "route_effective"):
            if name not in entry or (entry[name] is not None and type(entry[name]) is not bool):
                raise ValueError("Invalid layer evidence")
            facts.append(entry[name])
    if record["state"] == "FULL" and (record["requested"] is not True or record["availability"] != "online"
                                     or not all(fact is True for fact in facts) or record.get("reasons") != []):
        raise ValueError("FULL needs affirmative evidence from both layers")
    return {"state": record["state"], "observed_at": observed,
            "expires_at": min(expires, wall + expires_continuous - continuous)}


def protection_state(directory: Path | None = None, *, clock=None) -> dict:
    """Return a small verified state, with UNKNOWN for every unavailable receipt."""
    try:
        directory = directory or _mac_state("egress-guard-telemetry", "EGT_DIR")
        record = _read_state(directory, "protection-state.json")
        return _current_state(record, clock() if clock else _mac_clock())
    except (OSError, ValueError, TypeError, OverflowError, RuntimeError, AttributeError):
        return {"state": "UNKNOWN", "observed_at": None, "expires_at": None}


def valid_host(host) -> bool:
    if not isinstance(host, str) or len(host) > 253 or "%" in host:
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return bool(address.is_global and not address.is_multicast and not address.is_reserved
                    and not getattr(address, "is_site_local", False))
    except ValueError:
        return bool(HOST.fullmatch(host) and not host.rsplit(".", 1)[1].isdigit()
                    and not host.endswith((".local", ".localhost", ".internal", ".lan", ".invalid")))


def refusal_reason(host: str, directory: Path | None = None) -> dict:
    if not valid_host(host):
        raise ValueError("Ask about one valid hostname or public IP")
    directory = directory or _mac_state("egress-guard", "EGRESS_GUARD_STATE")
    parent = _private_dir(directory)
    try:
        info = os.stat("decision.sock", dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Decision socket is not private")
        deadline = time.monotonic() + 4.5
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            connection.connect(str(directory / "decision.sock"))
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            connection.sendall(json.dumps({"schema": 1, "command": "refusal-reason", "host": host}).encode() + b"\n")
            body = bytearray()
            while len(body) <= MAX_DECISION_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Decision lookup expired")
                connection.settimeout(remaining)
                chunk = connection.recv(min(1024, MAX_DECISION_BYTES + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if body.endswith(b"\n"):
                    break
    finally:
        os.close(parent)
    if not body.endswith(b"\n"):
        raise ValueError("Incomplete guard decision")
    value = loads(bytes(body), limit=MAX_DECISION_BYTES, depth_limit=3)
    if (not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("ok") is not True or value.get("host") != host or type(value.get("blocked")) is not bool
            or type(value.get("can_allow")) is not bool or value.get("layer") not in (None, "proxy", "dns-filter")
            or (value["blocked"] != (value["layer"] is not None))
            or not (value.get("source") is None or isinstance(value["source"], str) and len(value["source"]) <= 64)
            or not isinstance(value.get("allow_file"), str) or len(value["allow_file"]) > 200):
        raise ValueError("Invalid guard decision")
    return {key: value[key] for key in ("host", "blocked", "layer", "source", "can_allow", "allow_file")}
