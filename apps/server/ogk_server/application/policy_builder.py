"""``PolicyBuilder``: the next signed policy of a child, shared by every use case that publishes one.

``PublishPolicy`` (T-020) builds version ``n + 1`` from the latest body and the parent's edit;
``CreateChild`` (T-050) builds version 1 from ``default_policy_body`` so a new child has a real
signed policy from the start, never the placeholder default (``set_by.display = "-"``, 1970 times).
Both go through ``next_body`` (validated with the agent's strict ``PolicyBody`` **before** signing)
and stamp the parent's display name as "set by" (NT4).

Owner: SV-Server · Task: T-020, T-050
"""

from __future__ import annotations

import uuid

from ogk_core.domain.clock import Clock
from ogk_core.domain.schedule import MINUTES_PER_DAY, Schedule
from pydantic import ValidationError

from ogk_server.application.policy_changes import PolicyChange, RuleLimitReached
from ogk_server.application.policy_edit import POLICY_LIFETIME, PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor, ChildRecord, NewPolicy, PolicyRecord, PolicySigner

MAX_DISPLAY_LENGTH = 64  # PolicySetBy.display: what the signed body can hold
# Version 1 restricts nothing (no quota, every cell open) and keeps SafeSearch strict: the parent sets
# the rules next. The same values as ``default_policy_body``.
FIRST_EDIT = PolicyEdit(MINUTES_PER_DAY, MINUTES_PER_DAY, Schedule.all_open(), Schedule.all_open())


class PolicyBuilder:
    def __init__(self, signer: PolicySigner, clock: Clock) -> None:
        self._signer = signer
        self._clock = clock

    def first(self, actor: Actor, child: ChildRecord, change: PolicyChange = FIRST_EDIT) -> NewPolicy:
        """Version 1 of a new child (``POST /children``)."""
        return self.next(actor, child, None, change)

    def next(self, actor: Actor, child: ChildRecord, latest: PolicyRecord | None, change: PolicyChange) -> NewPolicy:
        """The next signed policy. ``issued_at`` has whole seconds so the body and the column agree."""
        display = _display(actor)
        issued_at = self._clock.wall().replace(microsecond=0)
        if latest is not None and latest.body.get("child_id") != str(child.id):
            raise ValueError("the stored policy names another child")  # corrupt data: never sign it onwards
        base = default_policy_body(child.id) if latest is None else latest.body
        policy_id = uuid.uuid4()
        version = 1 if latest is None else latest.version + 1
        try:
            body = next_body(base, change, policy_id=policy_id, version=version, issued_at=issued_at, display=display)
        except ValidationError as error:  # its text quotes the input (names, stored fields) and would reach the logs
            if any(item["type"] == "too_long" for item in error.errors()):
                raise RuleLimitReached from None  # apps / domains / budgets past the signed format's limits
            raise ValueError("invalid policy body") from None
        return NewPolicy(
            id=policy_id,
            version=version,
            body=body,
            signature=self._signer.sign(body),
            kid=self._signer.kid,
            issued_at=issued_at,
            expires_at=issued_at + POLICY_LIFETIME,
            created_by=actor.id,  # type: ignore[arg-type]  # _display checked it
        )


def _display(actor: Actor) -> str:
    """The parent's name for "set by"; a missing or unusable one is a bug, never an anonymous policy."""
    if actor.display is None or actor.id is None:
        raise ValueError("a parent actor needs a display name to set rules (NT4)")
    if not actor.display.strip() or len(actor.display) > MAX_DISPLAY_LENGTH:
        raise ValueError(f"display name must have a visible character and at most {MAX_DISPLAY_LENGTH}")
    return actor.display
