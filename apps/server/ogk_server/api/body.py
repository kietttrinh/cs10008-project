"""A request body read under a hard size limit, with optional gzip (spec T-040 §3, 03 §2, 04 §5).

``read_json_body`` is for routes whose body must be bounded *before* FastAPI/Pydantic see it:

* ``Content-Type`` must be ``application/json`` (parameters such as ``charset`` allowed) → else 415.
* ``Content-Length`` over the limit → 413 at once; without it the stream is counted and stops at
  ``limit + 1`` bytes, so at most ``limit`` plus one chunk is ever held in memory.
* ``Content-Encoding: gzip`` is inflated with ``max_length = limit + 1``: whatever the ratio, no more
  than that is ever produced (a "zip bomb" is a 413, not an out-of-memory). A broken stream (bad
  CRC, truncated, trailing bytes, a second member) → 400 ``invalid_gzip``.
* ``identity`` or no header = plain; any other value (``br``, ``deflate``, ``gzip, gzip``) → 415.

The limit is one number for the wire and the inflated size. Errors never echo the body.

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import zlib

from fastapi import Request

# The wire size is already capped at 256 KiB by T-050's BodySizeLimit middleware (and Caddy); this cap bounds
# the *inflated* size of a gzip body (largest legal batch ≈ 270 KB plain: 500 events × 253-char subject).
MAX_BATCH_BYTES = 512 * 1024
_GZIP_WBITS = 16 + zlib.MAX_WBITS  # gzip wrapper only (RFC 1952)


class BodyRejected(Exception):
    """The body is refused before parsing: ``status`` and a stable problem+json ``code`` (api/problems.py)."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def _too_large() -> BodyRejected:
    return BodyRejected(413, "batch_too_large")


async def read_json_body(request: Request, limit: int) -> bytes:
    """The (inflated) body of ``request``, at most ``limit`` bytes; raises ``BodyRejected`` otherwise."""
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise BodyRejected(415, "unsupported_media_type")
    values = request.headers.getlist("content-encoding")
    if len(values) > 1:  # "gzip" + "gzip", or any stacking: never guess which one counts
        raise BodyRejected(415, "unsupported_encoding")
    encoding = values[0].strip().lower() or "identity" if values else "identity"
    if encoding not in ("identity", "gzip"):
        raise BodyRejected(415, "unsupported_encoding")
    raw = await _read_limited(request, limit)
    return _inflate(raw, limit) if encoding == "gzip" else raw


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise _too_large()
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise _too_large()  # stop reading: the rest of the body is never pulled in
        chunks.append(chunk)
    return b"".join(chunks)


def _inflate(raw: bytes, limit: int) -> bytes:
    inflater = zlib.decompressobj(wbits=_GZIP_WBITS)
    try:
        body = inflater.decompress(raw, limit + 1)
    except zlib.error:
        raise BodyRejected(400, "invalid_gzip") from None
    if len(body) > limit:
        raise _too_large()
    if not inflater.eof or inflater.unused_data:  # truncated, or bytes after the first gzip member
        raise BodyRejected(400, "invalid_gzip")
    return body
