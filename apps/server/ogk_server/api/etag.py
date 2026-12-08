"""ETag of a signed policy and the ``If-None-Match`` check behind ``304 Not Modified`` (03 §3.3).

The tag is the policy version, ``"v<version>"``: versions only grow and a row is never updated,
so one version always means the same signed bytes. ``If-None-Match`` uses the weak comparison of
RFC 9110 §13.1.2 (``W/`` ignored), a comma-separated list, or ``*``. Parsing is a plain split
with a length cap (no regex, so no backtracking); an over-long header is ignored, and the agent
simply gets the full policy.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

MAX_IF_NONE_MATCH = 1024  # bytes; a real agent sends one tag (~6 bytes)


def policy_etag(version: int) -> str:
    return f'"v{version}"'


def if_none_match_hits(header: str | None, current: str) -> bool:
    """True if ``header`` names ``current`` (or is ``*``): the client's copy is up to date."""
    if not header or len(header) > MAX_IF_NONE_MATCH:
        return False
    for part in header.split(","):
        tag = part.strip()
        if tag == "*":
            return True
        if tag.startswith("W/"):  # weak comparison: the prefix does not matter
            tag = tag[2:]
        if tag == current:
            return True
    return False
