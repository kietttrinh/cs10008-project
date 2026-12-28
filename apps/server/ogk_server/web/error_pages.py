"""A readable page for every error a browser meets; everything else keeps ``problem+json`` (T-118).

The page is the body of the failing response itself, with its own status: there is no ``/error``
route, so nobody can craft a link that shows a false error. It names nothing: no URL, id, child,
error code or exception text. No database or session is read, so it also works for a 500.

Owner: SV-Server · Task: T-118 · Template: SV-UI
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any

import structlog
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse

from ogk_server.web.i18n import apply_i18n_headers, request_locale, tr_for
from ogk_server.web.routes import templates

_BAD_REQUEST = ("dash.err.400.title", "dash.err.400.desc")
_GENERIC = ("dash.err.generic.title", "dash.err.generic.desc")
_TEXTS: dict[int, tuple[str, str]] = {
    400: _BAD_REQUEST,
    401: ("dash.err.401.title", "dash.err.401.desc"),
    403: ("dash.err.403.title", "dash.err.403.desc"),
    404: ("dash.err.404.title", "dash.err.404.desc"),
    405: _BAD_REQUEST,
    422: _BAD_REQUEST,
    500: ("dash.err.500.title", "dash.err.500.desc"),
    503: ("dash.err.503.title", "dash.err.503.desc"),
}
_RED = frozenset({403})  # with every 5xx; the others are amber, as in T-073
_BODY_HEADERS = frozenset({"content-type", "content-length"})  # they describe the replaced JSON body

_log = structlog.get_logger(__name__)

_Handler = Callable[[Request, Exception], Response | Awaitable[Response]]


def wants_page(request: Request) -> bool:
    """A browser navigation outside the API: not the agent, not a script's ``fetch``, not HTMX."""
    if request.scope["type"] != "http" or request.url.path.startswith("/api/"):
        return False
    headers = request.headers
    if "hx-request" in headers or headers.get("x-requested-with") == "fetch":
        return False
    return "text/html" in headers.get("accept", "").lower()


def error_page(request: Request, status: int, retry_after: int | None = None) -> HTMLResponse:
    """The page for ``status`` in the visitor's language (cookie, then ``Accept-Language``, then VI)."""
    loc = request_locale(request)
    tr = tr_for(loc)
    title_key, message_key = _TEXTS.get(status, _GENERIC)
    title, message = tr.t(title_key), tr.t(message_key)
    headers = {"Cache-Control": "no-store", "Vary": "Accept"}
    if status == 429 and retry_after is not None:
        title, message = tr.t("dash.err.429.title"), tr.t("dash.err.too_many", seconds=retry_after)
        headers["Retry-After"] = str(retry_after)
    context: dict[str, Any] = {
        "status": status,
        "reason": HTTPStatus(status).phrase,
        "tone": "error" if status >= 500 or status in _RED else "warn",
        "title": title,
        "message": message,
        "t": tr.t,
        "fmt": tr,
        "lang": loc,
        "csrf_token": "",
        "hide_nav": True,
    }
    page = templates.TemplateResponse(
        request=request, name="error.html", status_code=status, context=context, headers=headers
    )
    return apply_i18n_headers(page, loc)


def _as_page(request: Request, original: Response) -> Response:
    """``original`` with a page for a body; its status and other headers stay. Falls back to it."""
    raw = original.headers.get("retry-after", "")
    try:
        page = error_page(request, original.status_code, int(raw) if raw.isdecimal() else None)
    except Exception as exc:  # the error answer must never fail itself
        _log.error("error_page_failed", code=type(exc).__name__)
        return original
    for name, value in original.headers.items():
        if name not in _BODY_HEADERS:
            page.headers.setdefault(name, value)
    return page


def _with_page(handler: _Handler) -> _Handler:
    async def handle(request: Request, exc: Exception) -> Response:
        result = handler(request, exc)
        response = await result if inspect.isawaitable(result) else result
        return _as_page(request, response) if wants_page(request) else response

    return handle


def install_error_pages(app: FastAPI) -> None:
    """Wrap the installed handlers; call it after ``install_problem_handlers``, which decides the status."""
    for error, handler in list(app.exception_handlers.items()):
        app.add_exception_handler(error, _with_page(handler))
