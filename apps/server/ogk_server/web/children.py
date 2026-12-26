"""``ListChildren``: the children in the dashboard header → ``ChildSummaryVM`` (contract B).

A read model, so it lives in ``web/`` like ``GetRulesPage`` and runs on the read-only unit of work.
Sorted by name here, not in SQL: the names are encrypted in the database. The two count fields of
the view model stay 0, no template shows them.

Owner: SV-Server · Task: T-104 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

from ogk_server.application.ports import Actor, EncryptedColumn, FieldCipher, UnitOfWork
from ogk_server.web.viewmodels import ChildSummaryVM


class ListChildren:
    def __init__(self, uow: UnitOfWork, cipher: FieldCipher) -> None:
        self._uow = uow
        self._cipher = cipher

    async def __call__(self, actor: Actor) -> list[ChildSummaryVM]:
        """Every child of the parent, by name; empty for a new account."""
        async with self._uow as uow:
            rows = await uow.children.list_of(actor)
        children = [
            ChildSummaryVM(
                id=str(row.id),
                name=self._cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, row.id, row.display_name_enc),
                age_preset=row.age_preset,
            )
            for row in rows
        ]
        return sorted(children, key=lambda child: (child.name.casefold(), child.id))
