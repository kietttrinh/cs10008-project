"""``GET /children/{child_id}/export``: the parent downloads a child's data as JSON (F3.4, spec T-125 §3 B).

A plain link: a signed-in parent already sees this data on the dashboard, so no password is asked (Q3).
Another site could make the browser start a download but never read it; the limits below bound that.

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import asyncio
import uuid

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from starlette.types import Message, Receive, Scope, Send

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import export_slot, limited_before_the_body, parent_ip_rate_limit, release_export_slot
from ogk_server.application.export_child import ExportChild
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.auth.deps import current_parent
from ogk_server.infra.uow import get_read_uow, get_uow

log = structlog.get_logger(__name__)
router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))

# A client that takes no data for this long is cut off, or it would keep the account's only slot (paused
# download, lost network). It bounds each send, not the download: a slow client that still reads finishes.
STALL_SEC = 120.0


class _ExportResponse(StreamingResponse):
    """Gives the account's export slot back when the download ends, is cut off, stalls, or never starts."""

    def __init__(self, request: Request, parent_id: str, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._request, self._parent_id = request, parent_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def bounded(message: Message) -> None:
            async with asyncio.timeout(STALL_SEC):
                await send(message)

        try:
            await super().__call__(scope, receive, bounded)
        finally:
            release_export_slot(self._request, self._parent_id)


def get_export_child(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> ExportChild:
    return ExportChild(uow, reader, request.app.state.field_cipher, request.app.state.clock)


async def owned_child(
    child_id: uuid.UUID,
    actor: Actor = Depends(current_parent),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
) -> uuid.UUID:
    """404 before the limits: a wrong id never uses up the parent's five exports."""
    async with reader as r:
        await r.children.get_owned(child_id, actor)
    return child_id


@router.get("/children/{child_id}/export", response_class=StreamingResponse)
async def export_child(
    request: Request,
    child_id: uuid.UUID = Depends(owned_child),  # noqa: B008
    actor: Actor = Depends(current_parent),  # noqa: B008
    ip: str = Depends(client_ip),
    use_case: ExportChild = Depends(get_export_child),  # noqa: B008
) -> StreamingResponse:
    """200, a JSON attachment; 401; 404 not your child; 422; 429 (5 an hour, 1 at a time per account).

    The file name holds the date only, never the child's name.
    """
    parent_id = str(actor.id)
    export_slot(request, parent_id)
    try:
        text = await use_case(actor, child_id, ip)
        name = f"ogk-export-{request.app.state.clock.wall():%Y-%m-%d}.json"
        headers = {"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"}
        log.info("child_exported", child_id=str(child_id))
        return _ExportResponse(request, parent_id, text, media_type="application/json", headers=headers)
    except BaseException:
        release_export_slot(request, parent_id)
        raise
