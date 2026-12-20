"""``GetRulesPage``: the category, app and domain lists the dashboard shows (F2.1-F2.5) → ``RulesPageVM``.

A read model of contract B, so it lives in ``web/`` (the ``application`` package must not import
``web``: import-linter), like ``GetScheduleSettings``. It runs on the read-only unit of work. The six
categories of F2.4 are always listed in the PDD order, with ``allow`` and no budget when the policy
says nothing about one; apps and domains come sorted by key so the page does not jump between loads.

Owner: SV-Server · Task: T-032 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

import uuid

from ogk_server.application.catalog import CATEGORIES
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.rule_audit import app_key, domain_key
from ogk_server.web.viewmodels import AppRuleVM, CategoryRuleVM, DomainRuleVM, RulesPageVM


class GetRulesPage:
    def __init__(self, uow: UnitOfWork) -> None:
        """``uow``: a read-only unit of work is enough, and the route should pass one."""
        self._uow = uow

    async def __call__(self, actor: Actor, child_id: uuid.UUID) -> RulesPageVM:
        """The child's latest rules; ``NotFound`` if ``actor`` may not see the child (404, 04 §5.5)."""
        async with self._uow as uow:
            child = await uow.children.get_owned(child_id, actor)
            latest = await uow.policies.latest(child.id, actor)
        body = default_policy_body(child.id) if latest is None else latest.body
        verdicts = body["category_verdicts"]
        budgets = {budget["category"]: budget["minutes"] for budget in body["budgets"]}
        return RulesPageVM(
            child_id=str(child.id),
            policy_version=0 if latest is None else latest.version,
            safesearch=body["safesearch"],
            categories=[CategoryRuleVM(c, verdicts.get(c, "allow"), budgets.get(c)) for c in CATEGORIES],
            apps=[
                AppRuleVM(rule["name"], rule["category"], rule["verdict"], rule.get("sha256"))
                for rule in sorted(body["apps"], key=app_key)
            ],
            domains=[
                DomainRuleVM(rule["suffix"], rule["category"], rule["verdict"])
                for rule in sorted(body["domains"], key=domain_key)
            ],
        )
