"""Dashboard routes. Owner: SV-Server (logic) · Template: SV-UI.

The /web/demo/* routes only use fixtures so SV-UI can build the UI first — delete them once the real use cases
are done (T-041).

``GET /login`` (T-050) issues the login form's pre-session CSRF token (purpose ``login``), sets the
``__Host-ogk_pre`` cookie it is bound to and hands the token over in ``LoginVM.csrf_token``. Until
SV-UI renders ``login.html`` (T-025) it answers the view model as JSON, like the demo routes.
"""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ogk_server.auth.presession import LOGIN, PreSessionCsrf
from ogk_server.web.viewmodels import LoginVM, load_child_today

router = APIRouter(prefix="/web")
pages = APIRouter()


@pages.get("/login")
async def login_page(request: Request) -> JSONResponse:
    """The login page's data: a fresh pre-session token and its cookie (never cached)."""
    presession: PreSessionCsrf = request.app.state.presession
    cookie, token = presession.issue(LOGIN)
    # TODO(T-025): TemplateResponse("login.html", {"vm": vm, ...}) with the same cookie and headers
    response = JSONResponse(asdict(LoginVM(csrf_token=token)), headers={"Cache-Control": "no-store"})
    response.headers.append("set-cookie", PreSessionCsrf.cookie(cookie))
    return response


@router.get("/demo/child-today")
async def demo_child_today() -> dict:
    # TODO(T-072): return TemplateResponse("child.html", {"vm": vm, "t": tr.t, "fmt": tr, "lang": loc})
    return asdict(load_child_today())
