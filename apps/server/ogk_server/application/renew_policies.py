"""``RenewPolicies`` use case: keep every child's policy from running out (F4.7, review of PR #83).

A signed policy carries ``expires_at = issued_at + 7 days`` and nothing else extends it, so a family
that never edits its rules would have every PC report ``policy_expired`` from day 8, and a PC that
reboots without network would fall into the degraded mode although it was only offline for minutes.
This job closes that: when a child's latest policy is within ``RENEW_WINDOW`` of its end, it
publishes the **same rules as a new version** with a fresh ``expires_at``. Never a re-sign of the
same version, so the agent's rollback floor (version must grow) keeps working.

It runs on the server per child, whether or not any PC is online. A PC that was offline sees a
higher ``latest_policy_version`` at its next heartbeat and downloads the renewed policy. Nothing is
audited as a rule change: the rules, ``set_by`` and ``created_by`` are the parent's, unchanged.

Owner: SV-Server · Task: T-020, T-124
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.policy_edit import POLICY_LIFETIME, renewed_body
from ogk_server.application.ports import (
    Actor,
    NewPolicy,
    PolicyNudger,
    PolicySigner,
    RenewablePolicy,
    UnitOfWork,
    VersionTaken,
)
from ogk_server.application.publish_policy import nudge_policy

log = structlog.get_logger(__name__)

RENEW_WINDOW = timedelta(days=3)  # renew when less than this is left: a PC offline for up to ~4 days is safe
BATCH = 200  # children per round; the next round (the job runs hourly, or at once when the batch was full) goes on


@dataclass(frozen=True)
class RenewalReport:
    renewed: int
    skipped: int  # a parent saved first (``VersionTaken``): the child already has a newer, fresh policy
    failed: int  # a stored body that no longer validates, or another error for one child; the rest go on
    more: bool  # the batch was full and made progress: run again at once (children that keep failing do not spin it)


class RenewPolicies:
    def __init__(self, uow: UnitOfWork, signer: PolicySigner, nudger: PolicyNudger, clock: Clock) -> None:
        self._uow = uow
        self._signer = signer
        self._nudger = nudger
        self._clock = clock

    async def __call__(self) -> RenewalReport:
        """Renew every child whose latest policy ends within ``RENEW_WINDOW``; one transaction per child."""
        now = self._clock.wall()
        async with self._uow as uow:
            due = await uow.policies.expiring(now + RENEW_WINDOW, Actor.system(), BATCH)
        renewed = skipped = failed = 0
        for item in due:
            try:
                if await self._renew(item):
                    renewed += 1
                else:
                    skipped += 1
            except Exception as exc:  # one bad child must not stop the others; the log carries ids, never the body
                failed += 1
                log.error(
                    "policy_renewal_failed",
                    child_id=str(item.child.id),
                    version=item.version,
                    error_class=type(exc).__name__,
                )
        if due:
            log.info("policy_renewal_done", renewed=renewed, skipped=skipped, failed=failed)
        return RenewalReport(renewed, skipped, failed, more=len(due) == BATCH and renewed + skipped > 0)

    async def _renew(self, item: RenewablePolicy) -> bool:
        """Store ``version + 1`` with the same rules; False if a parent published it first."""
        issued_at = self._clock.wall().replace(microsecond=0)
        policy_id = uuid.uuid4()
        version = item.version + 1
        body = renewed_body(item.body, policy_id=policy_id, version=version, issued_at=issued_at)
        new = NewPolicy(
            id=policy_id,
            version=version,
            body=body,
            signature=self._signer.sign(body),
            kid=self._signer.kid,
            issued_at=issued_at,
            expires_at=issued_at + POLICY_LIFETIME,
            created_by=item.created_by,
        )
        try:
            async with self._uow as uow:
                await uow.policies.add(Actor.system(), item.child, new)
                await uow.commit()
        except VersionTaken:
            return False
        await nudge_policy(self._nudger, item.child.id, version)
        return True
