"""Optional one-shot native receiver. Browser aggregates never traverse a system proxy.

This is separate from the read-only receipts host. Chrome selects a private registered
launcher for one exact extension origin. Same-user native processes are not isolated.
"""
import sqlite3
import struct
import sys
import time

from . import native_host, protection_bridge
from .bounded_json import loads
from .paths import data_dir
from learn import ingest

HOST_NAME = "org.egress_guard.learning"
MAX_REQUEST_BYTES = ingest.MAX_BYTES + 128


def handle_request(request):
    if not isinstance(request, dict) or type(request.get("schema")) is not int or request["schema"] != 1:
        return {"schema": 1, "ok": False, "error": "unsupported-request"}
    if set(request) == {"schema", "command"} and request["command"] == "capabilities":
        return {"schema": 1, "ok": True, "product": "egress-guard", "transport": "native", "learning": True,
                "refusal_reason": True, "protection_state": True}
    if set(request) == {"schema", "command"} and request["command"] == "protection-state":
        return {"schema": 1, "ok": True, **protection_bridge.protection_state()}
    if set(request) == {"schema", "command", "host"} and request["command"] == "refusal-reason":
        try:
            return {"schema": 1, "ok": True, **protection_bridge.refusal_reason(request["host"])}
        except (OSError, ValueError, TypeError):
            return {"schema": 1, "ok": False, "error": "decision-unavailable"}
    if set(request) != {"schema", "command", "batch"} or request["command"] != "ingest":
        return {"schema": 1, "ok": False, "error": "unsupported-request"}
    try:
        return {"schema": 1, "ok": True, "accepted": ingest.ingest(request["batch"])}
    except (ValueError, TypeError, OverflowError):
        return {"schema": 1, "ok": False, "error": "invalid-batch"}
    except (OSError, sqlite3.Error):
        return {"schema": 1, "ok": False, "error": "local-store-unavailable"}


def serve(origin: str, *, incoming=None, outgoing=None) -> int:
    incoming = incoming if incoming is not None else sys.stdin.buffer
    outgoing = outgoing if outgoing is not None else sys.stdout.buffer
    matched = native_host.ORIGIN.fullmatch(origin) if isinstance(origin, str) else None
    if matched is None or native_host.extension_origin(matched.group(1)) != native_host._registered_origin(data_dir(), learning=True):
        raise ValueError("The requesting extension is not registered")
    deadline = time.monotonic() + native_host.REQUEST_SECONDS
    size = struct.unpack("=I", native_host._read_exact(incoming, 4, deadline))[0]
    if not 1 <= size <= MAX_REQUEST_BYTES:
        raise ValueError("Native message exceeds its size limit")
    request = loads(native_host._read_exact(incoming, size, deadline), limit=MAX_REQUEST_BYTES, depth_limit=6)
    encoded = native_host._encoded(handle_request(request))
    outgoing.write(struct.pack("=I", len(encoded)) + encoded)
    outgoing.flush()
    return 0
