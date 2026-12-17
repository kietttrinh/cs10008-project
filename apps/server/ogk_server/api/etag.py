"""ETag of a signed policy and the ``If-None-Match`` check behind ``304 Not Modified`` (03 §3.3).

The tag is the policy version, ``"v<version>"``: versions only grow and a row is never updated,
so one version always means the same signed bytes. A request that names a child
(``?child_id=``, spec T-084 §3.2) gets ``"<child_id>:v<version>"``, because a bare ``"v5"`` would
collide across the children of one PC; a request without ``child_id`` keeps the bare form the
agent already sends. The two forms never match each other. ``If-None-Match`` uses the weak comparison of
RFC 9110 §13.1.2 (``W/`` ignored), a comma-separated list (commas inside the quotes do not split),
or ``*`` alone. Parsing is a plain scan with a length cap (no regex, so no backtracking); an over-long
header is ignored, and the agent simply gets the full policy. A tag a compressing proxy derived from
ours (Caddy ``encode`` may turn ``"v41"`` into ``"v41-gzip"``) still matches: the content behind it
is the same version.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid

MAX_IF_NONE_MATCH = 1024  # bytes; a real agent sends one tag (~6 bytes)
_CODING_SUFFIXES = ("-gzip", "-zstd", "-br")  # what a compressing proxy may append inside the quotes


def policy_etag(version: int, child_id: uuid.UUID | None = None) -> str:
    """``"v<version>"``, or ``"<child_id>:v<version>"`` when the request named the child."""
    return f'"v{version}"' if child_id is None else f'"{child_id}:v{version}"'


def if_none_match_hits(header: str | None, current: str) -> bool:
    """True if ``header`` names ``current`` (or is ``*``): the client's copy is up to date."""
    if not header or len(header) > MAX_IF_NONE_MATCH:
        return False
    if header.strip() == "*":  # RFC 9110 §13.1.2: ``*`` is the whole value, never one member of a list
        return True
    for part in _split_tags(header):
        tag = part.strip()
        if tag.startswith("W/"):  # weak comparison: the prefix does not matter
            tag = tag[2:]
        if tag == current or _without_coding_suffix(tag) == current:
            return True
    return False


def _split_tags(header: str) -> list[str]:
    """Split on the commas that are outside double quotes (an entity-tag may contain a comma)."""
    parts: list[str] = []
    start = 0
    in_quotes = False
    for i, char in enumerate(header):
        if char == '"':
            in_quotes = not in_quotes
        elif char == "," and not in_quotes:
            parts.append(header[start:i])
            start = i + 1
    parts.append(header[start:])
    return parts


def _without_coding_suffix(tag: str) -> str:
    """``"v41-gzip"`` → ``"v41"``; any other tag unchanged (one suffix at most)."""
    for suffix in _CODING_SUFFIXES:
        if tag.endswith(f'{suffix}"'):
            return tag[: -len(suffix) - 1] + '"'
    return tag
