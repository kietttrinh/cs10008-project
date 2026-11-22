"""Dashboard routes. Owner: SV-Server (logic) · Template: SV-UI.

The /web/demo/* routes only use fixtures so SV-UI can build the UI first — delete them once the real use cases
are done (T-041).
"""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter

from ogk_server.web.viewmodels import load_child_today

router = APIRouter(prefix="/web")


@router.get("/demo/child-today")
async def demo_child_today() -> dict:
    # TODO(T-072): return TemplateResponse("child.html", {"vm": vm, "t": tr.t, "fmt": tr, "lang": loc})
    return asdict(load_child_today())
