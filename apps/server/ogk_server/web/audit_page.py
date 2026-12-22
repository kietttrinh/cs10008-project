"""``GetAuditPage``: the child's audit page (who changed what, when, from where) → ``AuditPageVM``.

A read model of contract B, so it lives in ``web/`` (``application`` must not import ``web``), like
``GetRulesPage``; it runs on the read-only unit of work and writes nothing (reading the audit leaves
no audit row). The rows come from ``AuditRepo.page_for_child`` (ownership filtered inside the query,
404 never 403); only codes, ids and times leave: ``action_code`` is the stored action unchanged and
the translation table is the UI's. ``child-view`` gets the same rows without the IP (PRIVACY §4).

Owner: SV-Server · Task: T-047 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

import uuid
from datetime import tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ogk_server.application.ports import Actor, AuditRow, EncryptedColumn, FieldCipher, UnitOfWork
from ogk_server.web.viewmodels import AuditEntryVM, AuditPageVM

DEFAULT_LIMIT = 50


class GetAuditPage:
    def __init__(self, uow: UnitOfWork, cipher: FieldCipher) -> None:
        """``uow``: a read-only unit of work is enough, and the route should pass one."""
        self._uow = uow
        self._cipher = cipher

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, before_seq: int | None = None, limit: int = DEFAULT_LIMIT
    ) -> AuditPageVM:
        """One page, newest first; ``NotFound`` if ``actor`` may not see the child (404, 04 §5.5)."""
        async with self._uow as uow:
            names = await uow.children.names_of(child_id, actor)  # the ownership check, before any audit row
            latest = await uow.policies.latest(child_id, actor)
            page = await uow.audit.page_for_child(actor, child_id, before_seq, limit)
        child_name = self._cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, names.child_id, names.child_name_enc)
        owner_name = self._cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, names.parent_id, names.parent_name_enc)
        zone = _zone_of(None if latest is None else latest.body.get("tz"))
        entries = [
            AuditEntryVM(
                seq=row.seq,
                ts=row.ts.astimezone(zone).isoformat(),
                actor_display=owner_name if row.actor_role == "parent" and row.actor_id == names.parent_id else None,
                actor_role=row.actor_role,
                action_code=row.action,
                target=child_name if row.target.startswith("child:") else "",
                ip=None if actor.role == "child-view" else row.ip,
                old_summary=row.old_value or {},
                new_summary=row.new_value or {},
            )
            for row in page.rows
        ]
        return AuditPageVM(
            child_id=str(child_id),
            entries=entries,
            chain_valid=page.chain_intact,
            next_before_seq=_next_before(page.has_more, page.rows),
        )


def _next_before(has_more: bool, rows: tuple[AuditRow, ...]) -> int | None:
    return rows[-1].seq if has_more and rows else None


def _zone_of(name: object) -> tzinfo:
    """The child's policy time zone; UTC when there is no policy or the name is unknown."""
    if isinstance(name, str):
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return ZoneInfo("UTC")
