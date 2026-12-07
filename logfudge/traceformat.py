"""Reading and writing trace files.

A trace is one JSON document. File contents are stored base64 encoded so
binary files survive the round trip.
"""

import base64
import json

FORMAT_VERSION = 2


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def save(trace: dict, path: str) -> None:
    trace = dict(trace, format_version=FORMAT_VERSION)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(trace, f, indent=1)
        f.write("\n")


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        trace = json.load(f)
    version = trace.get("format_version")
    if version != FORMAT_VERSION:
        raise ValueError(f"{path}: unsupported trace format {version!r}, "
                         f"expected {FORMAT_VERSION}")
    return trace
