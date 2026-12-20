"""Pure-ASGI request body limit: 413 before any handler runs (spec T-050 §3, 05 §3).

Caddy limits bodies to 256 KiB in front of the server, but the app must not rely on it (a lab
without Caddy, a misconfigured proxy). With a ``Content-Length`` over the limit the request is
refused at once, without reading the body. Without one (chunked upload), the body is read up to
the limit and then replayed to the app; one byte more and the answer is 413. The ASGI server
already enforces that a body matches its ``Content-Length``. WebSocket and lifespan pass through.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodySizeLimit:
    """``max_bytes`` is read per request (settings are loaded at startup, after the app is built)."""

    def __init__(self, app: ASGIApp, max_bytes: Callable[[], int], too_large: ASGIApp) -> None:
        self._app = app
        self._max_bytes = max_bytes
        self._too_large = too_large  # the 413 response, e.g. a problem+json ``JSONResponse``

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        limit = self._max_bytes()
        length = _content_length(scope)
        if length is not None:
            if length > limit:
                await self._too_large(scope, receive, send)
            else:
                await self._app(scope, receive, send)
            return
        messages = await _read_up_to(receive, limit)
        if messages is None:
            await self._too_large(scope, receive, send)
        elif messages:
            await self._app(scope, _replay(messages, receive), send)


def _content_length(scope: Scope) -> int | None:
    """The declared length, or None when absent or unreadable (then the bytes are counted)."""
    values = [v for k, v in scope.get("headers", []) if k == b"content-length"]
    if len(values) != 1 or not values[0].isdigit():
        return None
    return int(values[0])


async def _read_up_to(receive: Receive, limit: int) -> list[Message] | None:
    """Every ``http.request`` message of the body; None past ``limit``; [] if the client left."""
    messages: list[Message] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return []  # http.disconnect: nobody to answer
        total += len(message.get("body", b""))
        if total > limit:
            return None
        messages.append(message)
        if not message.get("more_body", False):
            return messages


def _replay(messages: list[Message], receive: Receive) -> Receive:
    pending = list(messages)

    async def replayed() -> dict[str, Any]:
        return pending.pop(0) if pending else await receive()

    return replayed
