"""Path-only telemetry normalization. Keep endpoint structure, redact common identifier patterns."""
from __future__ import annotations  # the scheduled run uses /usr/bin/python3 (3.9)

import re
from urllib.parse import unquote

PRIVATE_PARENT = re.compile(r"(?:users?|accounts?|members?|customers?|patients?|profiles?|u|auth|oauth2?|sso|login|access|codes?|keys?|apikey|credentials?|reset|password-reset|reset-password|recover|recovery|tokens?|sessions?|invite|invites|invitations|activate|activation|verify|verification)", re.I)
PUBLIC_ACCOUNT = re.compile(r"(?:me|self|current)", re.I)


def normalize_path(path):
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096:
        return None
    parts, previous = [], ""
    for raw in re.split(r"[?#]", path, maxsplit=1)[0].split("/"):
        part = raw
        try:
            for _ in range(3):
                if not re.search(r"%[0-9a-f]{2}", part, re.I):
                    break
                decoded = unquote(part, errors="strict")
                if decoded == part:
                    break
                part = decoded
        except (UnicodeError, ValueError):
            part = "_id"
        private = (PRIVATE_PARENT.fullmatch(previous) and part and not PUBLIC_ACCOUNT.fullmatch(part)) or any((
            re.search(r"[@\/;%?#=\x00-\x20\x7f]", part), len(part) > 64,
            re.search(r"\d{4,}", part), re.search(r"[a-f0-9]{12,}", part, re.I),
            re.fullmatch(r"[a-z0-9_-]{20,}(?:\.[a-z0-9_-]+)*", part, re.I),
            re.fullmatch(r"[a-z0-9_-]{12,}(?:\.[a-z0-9_-]+)*", part, re.I) and re.search(r"[A-Z]", part) and re.search(r"[a-z0-9]", part),
            re.fullmatch(r"[a-z0-9_-]+\.[a-z0-9_-]+\.[a-z0-9_-]+", part, re.I)))
        previous = part
        parts.append("_id" if private else part)
    return "/".join(parts)


def encode_key(text):
    pieces = [":" if b == 47 else "__" if b == 95 else chr(b) if chr(b).isascii() and (chr(b).isalnum() or chr(b) in ".-") else f"_{b:02x}" for b in text.encode()]
    if sum(map(len, pieces)) <= 64:
        return "".join(pieces)
    output = ""
    for piece in pieces:
        if len(output) + len(piece) > 61:
            break
        output += piece
    return output + "_zz"


def decode_key(key: str) -> tuple[str | None, bool]:
    """A telemetry feature key back to its path or name (browser/core/telemetry.js encodeKey): ":" is "/", "__" is "_",
    "_hh" a byte, a trailing "_zz" marks a cut. Keys written before the encoding (raw paths starting "/") pass through.
    Returns (text, truncated); (None, False) for a malformed key."""
    if key.startswith("/"):
        return key, False
    out, i = bytearray(), 0
    while i < len(key):
        ch = key[i]
        if ch == ":":
            out.append(0x2F)
        elif ch != "_":
            out.extend(ch.encode())
        elif key[i + 1:i + 2] == "_":
            out.append(0x5F)
            i += 1
        elif key[i + 1:i + 3] == "zz":
            return out.decode("utf-8", errors="replace"), True
        else:
            try:
                out.append(int(key[i + 1:i + 3], 16))
            except ValueError:
                return None, False
            i += 2
        i += 1
    return out.decode("utf-8", errors="replace"), False
