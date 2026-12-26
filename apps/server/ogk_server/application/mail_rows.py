"""Delete signup and password reset rows once the mail quotas no longer count them (spec T-085 §0 D5).

The per-address, per-account and server-wide quotas count rows of the last 24 hours (§3.18), so a
row is kept exactly that long, then deleted with its token hash and, for an unused signup link, its
encrypted email. T-046's retention job may later take this over.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

from datetime import timedelta

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import UnitOfWork

KEEP_FOR = timedelta(hours=24)


class SweepMailRows:
    """One round: delete both tables' rows created more than 24 hours ago; returns how many."""

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self) -> int:
        async with self._uow as u:
            cutoff = self._clock.wall() - KEEP_FOR
            deleted = await u.signup_requests.delete_created_before(cutoff)
            deleted += await u.password_resets.delete_created_before(cutoff)
            await u.commit()
        return deleted
