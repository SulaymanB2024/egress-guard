"""Path-only telemetry normalization. Never retain the text of a path segment."""
from __future__ import annotations  # the scheduled run uses /usr/bin/python3 (3.9)

import re
from urllib.parse import unquote

# A closed vocabulary, not a test for whether arbitrary text "looks private".
# Even known words are replaced, not preserved. Unknown strings (including
# names, short account IDs, encoded delimiters and filenames) are opaque.
WORDS = frozenset("api assets auth beacon cart collect content data event events health image images "
                  "index login logout page pages pixel public query register search session settings "
                  "status telemetry track tracker user users verify".split())
TOKENS = frozenset(("{num}", "{hex}", "{uuid}", "{word}", "{other}"))
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def segment_type(raw):
    if raw in TOKENS:
        return raw
    try:
        part = unquote(raw, errors="strict")
    except (UnicodeError, ValueError):
        return "{other}"
    if UUID.fullmatch(part):
        return "{uuid}"
    if re.fullmatch(r"[0-9]+", part):
        return "{num}"
    if part.lower() in WORDS:
        return "{word}"
    if re.fullmatch(r"[0-9a-f]{8,}", part, re.I):
        return "{hex}"
    return "{other}"


def normalize_path(path):
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096:
        return None
    parts = re.split(r"[?#]", path, maxsplit=1)[0].split("/")
    if len(parts) > 33:
        return None
    return "/".join(segment_type(p) if p else "" for p in parts)


def normalize_feature_paths(features):
    """Apply the same structural privacy boundary to new and previously stored aggregates.

    A cut encoded key is not a path, and a shape that cannot fit the existing
    key budget is dropped rather than stored as a partial endpoint. Counts for
    different original paths with the same shape are merged.
    """
    safe = dict(features)
    for group in ("paths", "blocked_paths"):
        if group not in features:
            continue
        normalized = {}
        for key, count in (features[group] or {}).items():
            path, cut = decode_key(key)
            shape = None if cut else normalize_path(path)
            if shape:
                encoded = encode_key(shape)
                if not encoded.endswith("_zz"):
                    normalized[encoded] = normalized.get(encoded, 0) + count
        safe[group] = normalized
    return safe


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
