"""``GetChildProfiles``: the family's children, their PCs and pending clean-ups → ``ProfilesPageVM`` (contract B).

A read model on the read-only unit of work, like ``GetRulesPage``: three queries for the whole family,
each limited to the actor's own rows. It also carries what the page's forms must send back or offer:
the consent label, the accepted birth years and the child limit.

Owner: SV-Server · Task: T-095, T-123 · Contract B reviewer: SV-UI
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict

from ogk_core.domain.clock import Clock

from ogk_server.application.children import MAX_CHILDREN, accepted_birth_years, child_consent_max_birth_year
from ogk_server.application.enroll import CONSENT_VERSION
from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import Actor, FieldCipher, UnitOfWork
from ogk_server.web.children import child_summaries
from ogk_server.web.reports import is_online
from ogk_server.web.viewmodels import ChildProfileVM, PairedPcVM, PendingCleanupVM, ProfilesPageVM


class GetChildProfiles:
    def __init__(self, uow: UnitOfWork, cipher: FieldCipher, clock: Clock) -> None:
        self._uow = uow
        self._cipher = cipher
        self._clock = clock

    async def __call__(self, actor: Actor) -> ProfilesPageVM:
        """``NotFound`` for any role but a parent; a new account gets empty lists."""
        now = self._clock.wall()
        async with self._uow as uow:
            rows = await uow.children.list_of(actor)
            bindings = await uow.profiles.list_of_family(actor)
            removals = await uow.removals.open_of_family(actor)
        children = child_summaries(rows, self._cipher)
        names = {child.id: child.name for child in children}
        children_on = Counter(b.device_id for b in bindings)
        pcs: defaultdict[uuid.UUID, list[PairedPcVM]] = defaultdict(list)
        for b in bindings:
            pcs[b.child_id].append(
                PairedPcVM(
                    device_id=str(b.device_id),
                    number=b.pc_number,
                    online=is_online(b.last_seen, now),
                    last_seen="" if b.last_seen is None else b.last_seen.isoformat(timespec="seconds"),
                    only_child=children_on[b.device_id] == 1,
                    flags=list(b.flags),
                )
            )
        return ProfilesPageVM(
            children=[ChildProfileVM(c.id, c.name, c.age_preset, pcs[uuid.UUID(c.id)]) for c in children],
            cleanups=[
                PendingCleanupVM(
                    str(r.device_id), names.get(str(r.child_id)), r.created_at.isoformat(timespec="seconds")
                )
                for r in removals
            ],
            birth_years=list(accepted_birth_years(now.date())),
            child_consent_max_birth_year=child_consent_max_birth_year(now.date()),
            child_limit=MAX_CHILDREN,
            consent_version=CONSENT_VERSION,
            tz=DEFAULT_TZ,
        )
