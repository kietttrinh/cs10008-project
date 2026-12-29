"""The browser protections of 04 §5.7, sent by the app itself (spec T-124 part B).

Caddy sends the same values, and its ``header`` block replaces ours, so each arrives once. The app does
not rely on it: a lab without Caddy or a mistake in the Caddyfile must not leave the pages open. It wraps
the whole app, outside Starlette's own 500 handler, so error answers carry the headers too. A header the
route already set is kept. WebSocket handshakes pass through.

``style-src 'unsafe-inline'``: the bar widths of the reports are ``style`` attributes. Scripts get no
exception. ``Strict-Transport-Security`` only when the dashboard's origin is https: on a plain-http lab
it would mean nothing, and must not be learned by accident.

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

from collections.abc import Callable

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",  # browsers without frame-ancestors
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
HSTS = "max-age=31536000"


class SecurityHeaders:
    """``https`` is read per response: the settings are loaded at startup, after the app is built."""

    def __init__(self, app: ASGIApp, https: Callable[[], bool]) -> None:
        self._app = app
        self._https = https

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
                if self._https():
                    headers.setdefault("Strict-Transport-Security", HSTS)
            await send(message)

        await self._app(scope, receive, send_with_headers)
