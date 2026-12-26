"""Trade a one-time pairing code for credentials over the pinned HTTPS connection.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import json
import ssl
from collections.abc import Awaitable, Callable

import httpx
from ogk_core.protocol.messages import ED25519_PUBKEY_B64, EnrollRequest, EnrollResponse
from pydantic import Field, ValidationError

from ogk_agent.service.sync_tls import PinMismatch, make_client
from ogk_agent.setup.connection import Connection

_PROBLEM_CODES = {
    "enroll_code_not_found": "code_not_found",
    "enroll_code_used": "code_used",
    "enroll_code_expired": "code_expired",
    "invalid_request": "code_malformed",
    "rate_limited": "too_many_tries",
}
_MAX_REPLY_BYTES = 16 * 1024


class EnrollmentError(Exception):
    """Expose only a locale code and safe, numeric parameters to the installer."""

    def __init__(self, code: str, *, seconds: int = 60) -> None:
        self.code = code
        self.params = {"seconds": seconds} if code == "too_many_tries" else {}
        super().__init__(code)


class Enrollment(EnrollResponse):
    """Keep the response contract while omitting the signing key from its representation."""

    server_pubkey: str = Field(pattern=ED25519_PUBKEY_B64, repr=False)


class _EnrollmentRequest(EnrollRequest):
    """Keep the request contract while omitting the agent key from its representation."""

    agent_pubkey: str = Field(pattern=ED25519_PUBKEY_B64, repr=False)


EnrollOnce = Callable[[Connection, str, str, str], Awaitable[EnrollResponse]]


def _transport_code(error: BaseException) -> str:
    """Find certificate failures wrapped by HTTPX, then distinguish dialing from possible delivery."""
    pending = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, (PinMismatch, ssl.SSLCertVerificationError)):
            return "untrusted"
        pending.extend(cause for cause in (current.__cause__, current.__context__) if cause is not None)
    if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
        return "unreachable"
    return "outcome_unknown"


def _problem_error(response: httpx.Response, raw: bytes) -> EnrollmentError:
    """Use the server's problem code and only accept a bounded number of retry seconds."""
    content_type = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    if content_type != "application/problem+json":
        return EnrollmentError("server_error")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return EnrollmentError("server_error")
    code = body.get("code") if isinstance(body, dict) else None
    result = _PROBLEM_CODES.get(code, "server_error") if isinstance(code, str) else "server_error"
    retry_after = response.headers.get("Retry-After", "").strip()
    seconds = int(retry_after) if len(retry_after) <= 9 and retry_after.isascii() and retry_after.isdecimal() else 60
    return EnrollmentError(result, seconds=seconds)


async def _read_reply(response: httpx.Response) -> EnrollResponse:
    """Wait for the entire bounded reply before deciding whether the code was accepted."""
    raw = bytearray()
    async for chunk in response.aiter_bytes():
        if len(raw) + len(chunk) > _MAX_REPLY_BYTES:
            raise EnrollmentError("outcome_unknown")
        raw.extend(chunk)
    if response.status_code != 201:
        raise _problem_error(response, bytes(raw))
    try:
        return Enrollment.model_validate_json(raw)
    except ValidationError:
        raise EnrollmentError("outcome_unknown") from None


async def enroll(connection: Connection, code: str, fingerprint_hash: str, agent_pubkey: str) -> EnrollResponse:
    """Send a single POST. A lost or unusable answer requires a new code."""
    if not (connection.config.server_url or "").startswith("https://"):
        raise EnrollmentError("untrusted")
    try:
        request = _EnrollmentRequest(code=code, fingerprint_hash=fingerprint_hash, agent_pubkey=agent_pubkey)
    except ValidationError:
        raise EnrollmentError("code_malformed") from None
    try:
        client = make_client(connection.config, "setup", ca_pem=connection.ca_pem)
    except httpx.InvalidURL:
        raise EnrollmentError("server_error") from None
    except (OSError, ValueError):
        raise EnrollmentError("untrusted") from None
    try:
        async with client, client.stream("POST", "enroll", json=request.model_dump()) as response:
            return await _read_reply(response)
    except (httpx.RequestError, OSError) as exc:
        raise EnrollmentError(_transport_code(exc)) from None
