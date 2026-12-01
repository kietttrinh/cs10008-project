"""Pairing use cases (F4.5, 02 §7.1): issue a one-time code, trade it for a device.

The code is the parent's consent (Decree 13/2023): 40 random bits from ``secrets`` as 8 Crockford
Base32 characters (no 0/O, 1/I/L confusion), shown as ``XXXX-XXXX``, valid 10 minutes, single
use. Only ``SHA256(canonical code)`` is stored; the plain code is returned once and never logged.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import timedelta

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import CROCKFORD_ALPHABET, ENROLL_CODE_LEN

from ogk_server.application.ports import Actor, NotFound, UnitOfWork

ENROLL_CODE_TTL = timedelta(minutes=10)


def enroll_code_hash(canonical_code: str) -> str:
    """What the database holds. ``canonical_code`` is the output of ``normalize_enroll_code``."""
    return hashlib.sha256(canonical_code.encode()).hexdigest()


class IssueEnrollCode:
    """A parent (or admin) creates a pairing code for one of their children."""

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, actor: Actor, child_id: uuid.UUID) -> str:
        """The code to show the parent, ``XXXX-XXXX``. ``NotFound`` if the actor may not pair this child."""
        if actor.role not in ("parent", "admin"):
            raise NotFound  # only a parent can consent; the child's own view cannot
        code = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(ENROLL_CODE_LEN))
        async with self._uow as uow:
            child = await uow.children.get_owned(child_id, actor)
            now = self._clock.wall()
            await uow.enroll_codes.add(enroll_code_hash(code), child.id, now, now + ENROLL_CODE_TTL)
            await uow.commit()
        half = ENROLL_CODE_LEN // 2
        return f"{code[:half]}-{code[half:]}"
