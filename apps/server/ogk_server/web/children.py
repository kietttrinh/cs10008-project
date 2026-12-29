"""``ListChildren``: the children in the dashboard header → ``ChildSummaryVM`` (contract B).

A read model, so it lives in ``web/`` like ``GetRulesPage`` and runs on the read-only unit of work.
Sorted by name here, not in SQL: the names are encrypted in the database. The picker shows
``pending_request_count`` as a badge (T-127); ``online_device_count`` stays 0, no template shows it.

Owner: SV-Server · Task: T-095, T-104, T-127 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

from collections.abc import Iterable

from ogk_server.application.ports import Actor, ChildListRow, EncryptedColumn, FieldCipher, UnitOfWork
from ogk_server.web.viewmodels import ChildSummaryVM


def child_summaries(rows: Iterable[ChildListRow], cipher: FieldCipher) -> list[ChildSummaryVM]:
    """The names decrypted, sorted by name."""
    children = [
        ChildSummaryVM(
            id=str(row.id),
            name=cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, row.id, row.display_name_enc),
            age_preset=row.age_preset,
            pending_request_count=row.pending_requests,
        )
        for row in rows
    ]
    return sorted(children, key=lambda child: (child.name.casefold(), child.id))


class ListChildren:
    def __init__(self, uow: UnitOfWork, cipher: FieldCipher) -> None:
        self._uow = uow
        self._cipher = cipher

    async def __call__(self, actor: Actor) -> list[ChildSummaryVM]:
        """Every child of the parent, by name; empty for a new account."""
        async with self._uow as uow:
            rows = await uow.children.list_of(actor)
        return child_summaries(rows, self._cipher)
