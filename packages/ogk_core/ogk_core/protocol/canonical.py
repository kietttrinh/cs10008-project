"""Canonical JSON (a subset of RFC 8785) for Ed25519 signing. Owner: SV-Server."""

from __future__ import annotations

import json
from typing import Any


def jcs(obj: Any) -> bytes:
    """Same content → same bytes (sorted keys, no whitespace). Floats are forbidden to avoid number-formatting drift."""

    def check(o: Any) -> None:
        if isinstance(o, float):
            raise TypeError("OGK policies do not use floats — use int (seconds, minutes)")
        if isinstance(o, dict):
            for v in o.values():
                check(v)
        if isinstance(o, list):
            for v in o:
                check(v)

    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
