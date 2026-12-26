"""``SetParentLocale``: remember the dashboard language on the account, for every browser (F6.2, F6.3).

Not audited (spec T-104 D7): a display preference changes nothing for the child. The caller has
checked the value against the supported languages; the table's CHECK is the last line of defence.

Owner: SV-Server · Task: T-104
"""

from __future__ import annotations

from ogk_server.application.ports import Actor, UnitOfWork


class SetParentLocale:
    def __init__(self, uow: UnitOfWork) -> None:
        self._uow = uow

    async def __call__(self, actor: Actor, current: str, chosen: str) -> None:
        """Write only a change, so pressing the active button again takes no write lock."""
        if chosen == current:
            return
        async with self._uow as uow:
            await uow.parents.set_locale(actor, chosen)
            await uow.commit()
