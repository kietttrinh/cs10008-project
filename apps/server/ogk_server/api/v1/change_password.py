"""``POST /auth/change-password``: a logged-in parent replaces the password (F5, spec T-114 §3.1).

An ordinary parent route: the per-IP bucket before the body, then the session, its own bucket and
CSRF (``current_session``). A wrong current password is 403, because 401 means "logged out" to the
dashboard (T-099). At most 10 attempts an hour per account, because each change can cost a mail.
The session that asked stays logged in with the same cookie; every other one ends.

Logs carry the account id only: never a password or the email.

Owner: SV-Server · Task: T-114
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import change_password_rate_limit, limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.v1.auth import NEW_PASSWORD_FIELD_MAX, NO_STORE, PASSWORD_MAX
from ogk_server.api.v1.second_factor import get_confirm_password
from ogk_server.application.change_password import ChangePassword
from ogk_server.application.login import SessionContext
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.totp_settings import ConfirmPassword
from ogk_server.auth.deps import current_session
from ogk_server.infra.uow import get_read_uow, get_uow

log = structlog.get_logger(__name__)
router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    current_password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    new_password: str = Field(max_length=NEW_PASSWORD_FIELD_MAX)  # never stripped; length and rules → 422 codes


def get_change_password(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    reader: UnitOfWork = Depends(get_read_uow),  # noqa: B008
    confirm: ConfirmPassword = Depends(get_confirm_password),  # noqa: B008
) -> ChangePassword:
    s = request.app.state
    return ChangePassword(
        uow, reader, confirm, s.field_cipher, s.passwords, s.notice_outbox, s.mail_texts, s.totp_setups, s.clock
    )


@router.post("/auth/change-password", status_code=204)
async def change_password(
    request: Request,
    body: ChangePasswordRequest,
    context: SessionContext = Depends(current_session),  # noqa: B008
    use_case: ChangePassword = Depends(get_change_password),  # noqa: B008
) -> Response:
    """204; 401; 403 ``wrong_password`` / ``csrf_failed``; 422 with a rule code; 423; 429; 503."""
    change_password_rate_limit(request, str(context.parent.id))
    await use_case(context, body.current_password, body.new_password, await client_ip(request))
    log.info("parent_password_changed", parent_id=str(context.parent.id))
    return Response(status_code=204, headers=NO_STORE)
