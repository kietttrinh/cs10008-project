"""``CreateChild`` (F4.1, T-084): a parent adds a child profile; it gets a signed policy v1 at once.

One write transaction (the SQLite write lock, so the count and the insert cannot race): count the
parent's children (at most 10) → insert the child (``parent_id`` from the actor, the name through
``FieldCipher``) → policy v1 built by ``PolicyBuilder.first`` → audit ``child.created``. The age
preset is derived from the birth year and the **server's** year, never sent by the client. The
audit row holds no name and no year (NT2): ``{age_preset, policy_version}`` only.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from ogk_core.domain.clock import Clock

from ogk_server.application.policy_builder import PolicyBuilder
from ogk_server.application.ports import Actor, FieldCipher, NotFound, UnitOfWork

MAX_CHILDREN = 10  # per parent account (spec T-050 Q6)
MIN_AGE, MAX_AGE = 3, 17  # accepted ages, from the birth year and the server's year
CHILD_CREATED = "child.created"


class ChildLimitReached(Exception):
    """409 ``child_limit``: the parent already has ``MAX_CHILDREN`` children. Nothing written."""

    code = "child_limit"
    limit = MAX_CHILDREN


class BirthYearOutOfRange(Exception):
    """422: the birth year gives an age outside ``MIN_AGE``–``MAX_AGE`` in the server's year."""


@dataclass(frozen=True)
class CreatedChild:
    child_id: uuid.UUID
    age_preset: str


def age_preset(age: int) -> str:
    """6–11 → ``"6-11"``, 12–15 → ``"12-15"``, any other accepted age → ``"custom"`` (T-084)."""
    if 6 <= age <= 11:
        return "6-11"
    if 12 <= age <= 15:
        return "12-15"
    return "custom"


class CreateChild:
    def __init__(self, uow: UnitOfWork, builder: PolicyBuilder, cipher: FieldCipher, clock: Clock) -> None:
        self._uow = uow
        self._builder = builder
        self._cipher = cipher
        self._clock = clock

    async def __call__(self, actor: Actor, display_name: str, birth_year: int, ip: str | None) -> CreatedChild:
        """Raises ``NotFound`` (not a parent), ``BirthYearOutOfRange``, ``ChildLimitReached``."""
        if actor.role != "parent":
            raise NotFound
        age = self._clock.wall().year - birth_year
        if not MIN_AGE <= age <= MAX_AGE:
            raise BirthYearOutOfRange
        preset = age_preset(age)
        async with self._uow as u:
            if await u.children.count_of(actor) >= MAX_CHILDREN:
                raise ChildLimitReached
            child = await u.children.add(actor, self._cipher.encrypt(display_name), birth_year, preset)
            policy = self._builder.first(actor, child)
            await u.policies.add(actor, child, policy)
            new = {"age_preset": preset, "policy_version": policy.version}
            await u.audit.append(actor, ip, CHILD_CREATED, f"child:{child.id}", None, new)
            await u.commit()
        return CreatedChild(child.id, preset)
