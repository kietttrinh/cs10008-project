"""``GetScheduleSettings``: the quotas and 7×48 grids the dashboard form shows (F1.1, F1.2) → ``ScheduleVM``.

A read model of contract B, so it lives in ``web/`` (the ``application`` package must not import
``web``: import-linter). It depends only on the ports and on ``policy_edit``. It runs on the
read-only unit of work, so showing the form never waits for the write lock. ``policy_version`` is
what the dashboard posts back as ``base_version`` (optimistic concurrency, spec T-020 §2); a child
without a policy gets the defaults and version 0, which is also what ``PUT`` expects for its first one.

Owner: SV-Server · Task: T-020 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

import uuid

from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.web.viewmodels import ScheduleVM


class GetScheduleSettings:
    def __init__(self, uow: UnitOfWork) -> None:
        """``uow``: a read-only unit of work is enough, and the route should pass one."""
        self._uow = uow

    async def __call__(self, actor: Actor, child_id: uuid.UUID) -> ScheduleVM:
        """The child's latest settings; ``NotFound`` if ``actor`` may not see the child (404, 04 §5.5)."""
        async with self._uow as uow:
            child = await uow.children.get_owned(child_id, actor)
            latest = await uow.policies.latest(child.id, actor)
        body = default_policy_body(child.id) if latest is None else latest.body
        return ScheduleVM(
            child_id=str(child.id),
            weekday_b64=body["schedule"]["weekday"],
            weekend_b64=body["schedule"]["weekend"],
            quota_weekday_min=body["quota_min"]["weekday"],
            quota_weekend_min=body["quota_min"]["weekend"],
            tz=body["tz"],
            policy_version=0 if latest is None else latest.version,
            category_budgets={budget["category"]: budget["minutes"] for budget in body["budgets"]},
        )
