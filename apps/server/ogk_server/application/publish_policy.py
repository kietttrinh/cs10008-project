"""``PublishPolicy`` use case: a parent edits the quotas and the 7×48 grids → a new signed version (F1.1, F1.2).

One transaction (05 §3.2): ``get_owned`` → latest → version check → no-op check → build, validate
and sign the next body → store it → one audit row per changed group → commit. The nudge to the
child's PCs runs only after the commit and can never fail the request: the policy is already
stored, and the heartbeat delivers it within 60 s (F4.2). A parent never edits a stored policy:
every change is a new row with ``version + 1``, so the agent's anti-rollback rule keeps working.

Owner: SV-Server · Task: T-020, T-050
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.policy_changes import PolicyChange, is_noop
from ogk_server.application.policy_edit import audit_changes, default_policy_body
from ogk_server.application.ports import Actor, NotFound, PolicyNudger, PolicySigner, UnitOfWork, VersionTaken

log = structlog.get_logger(__name__)

PRESET_APPLIED = "policy.preset_applied"
NUDGE_TIMEOUT_SEC = 1.0  # a stuck WebSocket must not hold the parent's answer; the heartbeat delivers anyway


class PolicyConflict(Exception):
    """``base_version`` is not the child's latest version: someone saved first (another tab). Nothing written."""

    code = "policy_conflict"

    def __init__(self, current_version: int) -> None:
        super().__init__(self.code)
        self.current_version = current_version


@dataclass(frozen=True)
class PublishResult:
    version: int  # the new version, or the unchanged latest one when ``changed`` is False
    changed: bool


class PublishPolicy:
    def __init__(self, uow: UnitOfWork, signer: PolicySigner, nudger: PolicyNudger, clock: Clock) -> None:
        self._uow = uow
        self._builder = PolicyBuilder(signer, clock)
        self._nudger = nudger

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, edit: PolicyChange, base_version: int | None, ip: str | None
    ) -> PublishResult:
        """Publish ``edit`` as the child's next policy; ``base_version`` is the version the parent saw.

        ``base_version=None`` applies ``edit`` on the latest version without a version check: for
        single-rule edits, which name one key and so never overwrite another tab's change (spec T-032 Q3).
        ``RuleRejected`` (422) and ``RuleLimitReached`` (409) are raised before anything is written.

        Raises ``NotFound`` (not the parent's child, or not a parent: 404, 04 §5.5) before
        ``PolicyConflict`` (``base_version`` is stale), so a stranger learns nothing about versions.
        A stale ``base_version`` is a conflict *unless* ``edit`` equals what is already in force: then
        the save has in effect happened (typically its 200 was lost) and the answer is ``changed=False``.
        """
        if actor.role != "parent" or actor.id is None:
            raise NotFound  # only a parent sets rules: "Rule set by Mom" (NT4)
        try:
            result = await self._publish(actor, child_id, edit, base_version, ip)
        except VersionTaken:  # lost a race on a database without the SQLite write lock: same answer as a stale page
            raise PolicyConflict(await self._latest_version(actor, child_id)) from None
        if result.changed:
            await self._nudge(child_id, result.version)
        return result

    async def _latest_version(self, actor: Actor, child_id: uuid.UUID) -> int:
        async with self._uow as uow:  # a fresh transaction: the failed one was rolled back
            return await uow.policies.latest_version(child_id, actor)

    async def _publish(
        self, actor: Actor, child_id: uuid.UUID, edit: PolicyChange, base_version: int | None, ip: str | None
    ) -> PublishResult:
        """One transaction: store the next version, or report the latest one if ``edit`` changes nothing."""
        async with self._uow as uow:
            result = await self.publish_in(uow, actor, child_id, edit, base_version, ip)
            if result.changed:
                await uow.commit()
        return result

    async def publish_in(
        self,
        uow: UnitOfWork,
        actor: Actor,
        child_id: uuid.UUID,
        edit: PolicyChange,
        base_version: int | None,
        ip: str | None,
    ) -> PublishResult:
        """The work of one publish inside a unit of work the caller holds and commits (an approved child
        request, spec T-048 §3.3). Same checks and audit rows; the caller nudges after its commit."""
        child = await uow.children.get_owned(child_id, actor)
        latest = await uow.policies.latest(child_id, actor)
        current = 0 if latest is None else latest.version
        unchanged = latest is not None and is_noop(edit, latest.body)
        if base_version is not None and (base_version > current or (base_version < current and not unchanged)):
            raise PolicyConflict(current)
        if unchanged:
            # Already in force: a resent form, or a retry whose 200 was lost (the page still shows the
            # older version). No version, no audit, no nudge; idempotent like any PUT.
            return PublishResult(current, False)
        new = self._builder.next(actor, child, latest, edit)
        await uow.policies.add(actor, child, new)
        old_body = None if latest is None else latest.body
        summary_of = getattr(edit, "audit_summary", None)  # a preset: one summary row, not hundreds
        for action, old, changed in audit_changes(old_body, new.body, list_rules=summary_of is None):
            await uow.audit.append(actor, ip, action, f"child:{child.id}", old, changed)
        if summary_of is not None:
            summary = summary_of(default_policy_body(child.id) if old_body is None else old_body)
            await uow.audit.append(
                actor, ip, PRESET_APPLIED, f"child:{child.id}", None, {**summary, "policy_version": new.version}
            )
        return PublishResult(new.version, True)

    async def _nudge(self, child_id: uuid.UUID, version: int) -> None:
        await nudge_policy(self._nudger, child_id, version)

    async def nudge(self, child_id: uuid.UUID, version: int) -> None:
        """For a caller of ``publish_in``, after its commit: best effort, never raises."""
        await self._nudge(child_id, version)


async def nudge_policy(nudger: PolicyNudger, child_id: uuid.UUID, version: int) -> None:
    """Tell the child's PCs about ``version`` after its commit; gives up after 1 s and never raises."""
    try:
        async with asyncio.timeout(NUDGE_TIMEOUT_SEC):
            await nudger.policy_published(child_id, version)
    except Exception:  # includes TimeoutError: the policy is committed; the heartbeat still delivers it (F4.2)
        log.warning("policy_nudge_failed", child_id=str(child_id), version=version)
