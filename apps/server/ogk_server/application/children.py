"""``CreateChild`` (F4.1, T-084): a parent adds a child profile; it gets a signed policy v1 at once.

One write transaction (the SQLite write lock, so the count and the insert cannot race): count the
parent's children (at most 10) → insert the child (``parent_id`` from the actor, the name and the
birth year encrypted through ``FieldCipher`` for the id chosen here, spec T-051 D1) → policy v1
built by ``PolicyBuilder.first`` → audit ``child.created``. The age preset is derived from the
birth year and the **server's** year, never sent by the client. The audit row holds no name and
no year (NT2): ``{age_preset, policy_version}`` only, plus ``child_consent_confirmed`` for a child
aged 7 or older, whose own consent the parent must confirm (T-123; OGK's own rule,
stricter than Law 91/2025/QH15 Art. 24(2)).

Owner: SV-Server · Task: T-050, T-032, T-051, T-095, T-123, T-127
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date

from ogk_core.domain.clock import Clock

from ogk_server.application.policy_builder import FIRST_EDIT, PolicyBuilder
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.ports import Actor, EncryptedColumn, FieldCipher, NotFound, UnitOfWork
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.publish_policy import PRESET_APPLIED
from ogk_server.application.rule_changes import ApplyPreset, Chain

MAX_CHILDREN = 10  # per parent account (spec T-050 Q6)
MIN_AGE, MAX_AGE = 3, 17  # accepted ages, from the birth year and the server's year
CHILD_CONSENT_AGE = 7  # from this age the child must agree too (OGK's own rule, T-127)
CHILD_CREATED = "child.created"


class ChildLimitReached(Exception):
    """409 ``child_limit``: the parent already has ``MAX_CHILDREN`` children. Nothing written."""

    code = "child_limit"
    limit = MAX_CHILDREN


class BirthYearOutOfRange(Exception):
    """422: the birth year gives an age outside ``MIN_AGE``–``MAX_AGE`` in the server's year."""


class ChildConsentRequired(Exception):
    """422: the parent did not confirm that the child was told about OGK and agrees. Nothing written."""

    code = "child_consent_required"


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


def accepted_birth_years(today: date) -> range:
    """The birth years ``CreateChild`` accepts in the server's year, newest first."""
    return range(today.year - MIN_AGE, today.year - MAX_AGE - 1, -1)


def child_consent_max_birth_year(today: date) -> int:
    """A child born in this year or earlier needs its own consent, in the server's year."""
    return today.year - CHILD_CONSENT_AGE


def needs_child_consent(birth_year: int, today: date) -> bool:
    """Only the year is stored, so a child who turns 7 later this year already counts (the stricter side)."""
    return birth_year <= child_consent_max_birth_year(today)


class CreateChild:
    def __init__(
        self, uow: UnitOfWork, builder: PolicyBuilder, cipher: FieldCipher, clock: Clock, presets: PresetCatalog
    ) -> None:
        self._uow = uow
        self._builder = builder
        self._cipher = cipher
        self._clock = clock
        self._presets = presets

    async def __call__(
        self, actor: Actor, display_name: str, birth_year: int, ip: str | None, *, child_consent: bool
    ) -> CreatedChild:
        """Raises ``NotFound`` (not a parent), ``BirthYearOutOfRange``, ``ChildConsentRequired``,
        ``ChildLimitReached``."""
        if actor.role != "parent":
            raise NotFound
        now = self._clock.wall()
        if birth_year not in accepted_birth_years(now.date()):
            raise BirthYearOutOfRange
        asks_child = needs_child_consent(birth_year, now.date())
        if asks_child and not child_consent:
            raise ChildConsentRequired
        preset = age_preset(now.year - birth_year)
        async with self._uow as u:
            if await u.children.count_of(actor) >= MAX_CHILDREN:
                raise ChildLimitReached
            child_id = uuid.uuid4()  # chosen here: the encrypted name is bound to it (spec T-051 D1)
            name_enc = self._cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child_id, display_name)
            year_enc = self._cipher.encrypt(EncryptedColumn.CHILD_BIRTH_YEAR, child_id, str(birth_year))
            child = await u.children.add(actor, child_id, name_enc, year_enc, preset)
            applied = ApplyPreset(preset, self._presets) if preset in self._presets.presets else None
            policy = self._builder.first(actor, child, FIRST_EDIT if applied is None else Chain((FIRST_EDIT, applied)))
            await u.policies.add(actor, child, policy)
            new = {"age_preset": preset, "policy_version": policy.version}
            if asks_child:
                new["child_consent_confirmed"] = True
            await u.audit.append(actor, ip, CHILD_CREATED, f"child:{child.id}", None, new)
            if applied is not None:  # one summary row: the catalog's rules are not listed one by one
                summary = applied.audit_summary(FIRST_EDIT.apply(default_policy_body(child.id)))
                await u.audit.append(
                    actor, ip, PRESET_APPLIED, f"child:{child.id}", None, {**summary, "policy_version": policy.version}
                )
            await u.commit()
        return CreatedChild(child.id, preset)
