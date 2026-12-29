"""``POST /auth/delete-account``: a logged-in parent deletes the account for good (F3.4, spec T-125 §3 A).

An ordinary parent route, like ``change_password``: the per-IP bucket before the body, then the session,
CSRF and a bucket of its own per account. It answers 202 once the account is closed; the family's data is
erased after the answer, in the same process, and by the hourly job if that stops midway.

Logs carry the account id only: never a password, a code or the email.

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from pydantic import BaseModel, ConfigDict

from ogk_server.api.client_ip import client_ip
from ogk_server.api.limits import delete_account_rate_limit, limited_before_the_body, parent_ip_rate_limit
from ogk_server.api.v1.auth import NO_STORE
from ogk_server.api.v1.parent import deliver_unbind
from ogk_server.api.v1.second_factor import Code, Password, get_confirm_password, get_second_factor
from ogk_server.application.account_deletion import DeleteAccount, EraseAccount
from ogk_server.application.login import SessionContext
from ogk_server.application.ports import UnitOfWork
from ogk_server.application.second_factor import SecondFactor
from ogk_server.application.totp_settings import ConfirmPassword
from ogk_server.auth.deps import current_session
from ogk_server.auth.sessions import clear_session_cookie
from ogk_server.infra.uow import get_uow

log = structlog.get_logger(__name__)
router = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))


class DeleteAccountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    password: Password
    code: Code | None = None  # required when TOTP is on: 403 ``mfa_code_invalid`` without it


def get_delete_account(
    request: Request,
    uow: UnitOfWork = Depends(get_uow),  # noqa: B008
    confirm: ConfirmPassword = Depends(get_confirm_password),  # noqa: B008
    second_factor: SecondFactor = Depends(get_second_factor),  # noqa: B008
) -> DeleteAccount:
    s = request.app.state
    return DeleteAccount(
        uow,
        confirm,
        second_factor,
        s.command_signer,
        s.field_cipher,
        s.notice_outbox,
        s.mail_texts,
        s.totp_setups,
        s.clock,
    )


def get_erase_account(request: Request, uow: UnitOfWork = Depends(get_uow)) -> EraseAccount:  # noqa: B008
    return EraseAccount(uow, request.app.state.clock)


@router.post("/auth/delete-account", status_code=202, response_class=Response)
async def delete_account(
    request: Request,
    body: DeleteAccountRequest,
    background: BackgroundTasks,
    context: SessionContext = Depends(current_session),  # noqa: B008
    use_case: DeleteAccount = Depends(get_delete_account),  # noqa: B008
    erase: EraseAccount = Depends(get_erase_account),  # noqa: B008
) -> Response:
    """202, no body, the session cookie cleared. It cannot be undone.

    401; 403 ``wrong_password`` / ``mfa_code_invalid`` / ``csrf_failed``; 422; 423 ``account_locked``; 429; 503.
    Each PC erases its copy when its ``deprovision`` arrives (pushed now, otherwise at its next heartbeat).
    """
    delete_account_rate_limit(request, str(context.parent.id))
    detached = await use_case(context, body.password, body.code, await client_ip(request))
    log.info("account_closed", parent_id=str(context.parent.id))
    for item in detached:
        deliver_unbind(request, item.device_id, item.child_id, item.envelope)
    background.add_task(erase, context.parent.id)
    return Response(status_code=202, headers={"set-cookie": clear_session_cookie(), **NO_STORE}, background=background)
