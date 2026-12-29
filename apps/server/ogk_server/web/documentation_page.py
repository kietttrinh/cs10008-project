"""``GET /documentation``: the public guide and installer download page (F6.1, F6.2).

Anyone may open it. A signed-in parent gets the dashboard's nav and account menu around the same text,
so that answer holds the session's CSRF token and is never stored (spec T-126 §3 C).

Owner: SV-UI · Task: T-073, T-126 · Reviewer: SV-Server
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse
from ogk_core.i18n.translator import SUPPORTED

from ogk_server.application.login import SessionContext
from ogk_server.application.ports import Actor, parent_display_name
from ogk_server.auth.deps import optional_session
from ogk_server.infra.uow import get_read_uow
from ogk_server.web.children import ListChildren
from ogk_server.web.i18n import LANG_COOKIE, LANG_COOKIE_MAX_AGE, apply_i18n_headers, request_locale, tr_for
from ogk_server.web.pages import Page
from ogk_server.web.routes import is_https, templates

router = APIRouter()
_TEMPLATE = "documentation.html"


async def _signed_in_page(request: Request, session: SessionContext) -> HTMLResponse:
    cipher = request.app.state.field_cipher
    name = parent_display_name(cipher, session.parent)
    children = await ListChildren(get_read_uow(request), cipher)(Actor.parent(session.parent.id, display=name))
    return Page(request, session, children, account_name=name or "").for_family(_TEMPLATE, "docs")


def _public_page(request: Request, lang: str | None) -> HTMLResponse:
    loc = request_locale(request, query_lang=lang)
    context = {
        "lang": loc,
        "t": tr_for(loc).t,
        "hide_nav": True,
        "urls": None,
        "csrf_token": "",
        "signed_in": False,
        "active_nav": "docs",
    }
    return apply_i18n_headers(templates.TemplateResponse(request=request, name=_TEMPLATE, context=context), loc)


@router.get("/documentation", response_class=HTMLResponse)
async def documentation_page(
    request: Request,
    lang: str | None = Query(None, max_length=16),
    session: SessionContext | None = Depends(optional_session),  # noqa: B008
) -> HTMLResponse:
    chosen = lang if lang in SUPPORTED else None
    response = _public_page(request, chosen) if session is None else await _signed_in_page(request, session)
    if chosen is not None:
        response.set_cookie(
            LANG_COOKIE,
            chosen,
            max_age=LANG_COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
            path="/",
            secure=is_https(request),
        )
    return response
