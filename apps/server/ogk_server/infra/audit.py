"""Audit append-only + hash chain, verify_chain().

``hash = SHA256(prev_hash || JCS(row content))``; the first row links to 32 zero bytes (02 §5,
05 §3.4). Changing, inserting or deleting a row in the middle breaks every later link, so
tampering is detectable (F4.4, Integrity). ``row_content`` / ``row_hash`` are the single
definition of what is hashed: ``append`` and ``verify_chain()`` (T-047) both use them.
Rows never hold usage data, passwords, e-mails or secrets (``models.AuditLog``).

Owner: SV-Server · Task: T-011 (append), T-012 (exists_since), T-047 (verify_chain, API)
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from ogk_core.domain.clock import Clock
from ogk_core.protocol.canonical import jcs
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import Actor, ChainBreak, ChainReport
from ogk_server.infra.models import AUDIT_ACTOR_ROLES, AuditLog

GENESIS_HASH = b"\0" * 32

JsonObject = dict[str, Any]


def row_content(row: AuditLog) -> JsonObject:
    """The hashed part of a stored row (everything except ``seq``, ``prev_hash`` and ``hash``)."""
    return _content(row.ts, row.actor_id, row.actor_role, row.ip, row.action, row.target, row.old_value, row.new_value)


def row_hash(prev_hash: bytes, content: JsonObject) -> bytes:
    return hashlib.sha256(prev_hash + jcs(content)).digest()


def _content(
    ts: datetime,
    actor_id: uuid.UUID | None,
    actor_role: str,
    ip: str | None,
    action: str,
    target: str,
    old: JsonObject | None,
    new: JsonObject | None,
) -> JsonObject:
    return {
        "ts": ts.astimezone(UTC).isoformat(timespec="microseconds"),  # fixed format: stable hash
        "actor_id": None if actor_id is None else str(actor_id),
        "actor_role": actor_role,
        "ip": ip,
        "action": action,
        "target": target,
        "old_value": old,
        "new_value": new,
    }


class _ChainWalk:
    """State of one ``verify_chain`` pass: the intact prefix seen so far and the first break."""

    def __init__(self) -> None:
        self._rows = 0
        self._first_seq: int | None = None
        self._last_seq: int | None = None
        self._last_hash: bytes | None = None
        self._broken: tuple[int, ChainBreak] | None = None

    def accept(self, row: AuditLog) -> bool:
        """Check ``row`` against the previous one; False (and the break is recorded) if it fails."""
        expected_prev = GENESIS_HASH if self._last_hash is None else self._last_hash
        if row.prev_hash != expected_prev:
            self._broken = (row.seq, "bad_genesis" if self._last_hash is None else "link_broken")
            return False
        if row_hash(row.prev_hash, row_content(row)) != row.hash:
            self._broken = (row.seq, "hash_mismatch")
            return False
        self._rows += 1
        self._first_seq = row.seq if self._first_seq is None else self._first_seq
        self._last_seq, self._last_hash = row.seq, row.hash
        return True

    def report(self) -> ChainReport:
        broken = self._broken
        return ChainReport(
            ok=broken is None,
            rows=self._rows,
            first_seq=self._first_seq,
            last_seq=self._last_seq,
            last_hash=self._last_hash,
            broken_seq=None if broken is None else broken[0],
            reason=None if broken is None else broken[1],
        )


class SqlAuditRepo:
    """Implements ``application.ports.AuditRepo``; writes inside the caller's unit of work."""

    def __init__(self, session: AsyncSession, clock: Clock) -> None:
        self._s = session
        self._clock = clock

    async def exists_since(self, action: str, target: str, since: datetime) -> bool:
        """True if a row with this action and target was written at ``since`` or later.

        Uses ``ix_audit_log_target_ts``; for throttling a repeated system event (T-012).
        """
        stmt = select(AuditLog.seq).where(AuditLog.target == target, AuditLog.ts >= since, AuditLog.action == action)
        return (await self._s.scalar(stmt.limit(1))) is not None

    async def verify_chain(self, batch: int = 1000) -> ChainReport:
        """Walk the chain in ``seq`` order and name the first broken row (F4.4, 06 ``detects_edit``).

        Reads ``batch`` rows at a time (keyset on ``seq``) and forgets each one, so memory does not
        grow with the log. A row is checked for its link first (``prev_hash`` is the hash of the row
        before it, or 32 zero bytes for the first), then for its content; both with the same
        ``row_content`` / ``row_hash`` that ``append`` used. Read-only.
        """
        if batch < 1:
            raise ValueError("batch must be at least 1")
        walk = _ChainWalk()
        last_seq = 0
        while True:
            stmt = select(AuditLog).where(AuditLog.seq > last_seq).order_by(AuditLog.seq).limit(batch)
            rows = list((await self._s.scalars(stmt)).all())
            for row in rows:
                if not walk.accept(row):
                    return walk.report()
                self._s.expunge(row)
            if len(rows) < batch:
                return walk.report()
            last_seq = rows[-1].seq

    async def append(
        self,
        actor: Actor,
        ip: str | None,
        action: str,
        target: str,
        old: JsonObject | None = None,
        new: JsonObject | None = None,
    ) -> None:
        """Add one row linked to the latest one. Committed (or rolled back) with the unit of work."""
        if actor.role not in AUDIT_ACTOR_ROLES:
            raise ValueError(f"a {actor.role} actor cannot write the audit log")
        ts = self._clock.wall()
        content = _content(ts, actor.id, actor.role, ip, action, target, old, new)
        prev = await self._s.scalar(select(AuditLog.hash).order_by(AuditLog.seq.desc()).limit(1)) or GENESIS_HASH
        self._s.add(
            AuditLog(
                ts=ts,
                actor_id=actor.id,
                actor_role=actor.role,
                ip=ip,
                action=action,
                target=target,
                old_value=old,
                new_value=new,
                prev_hash=prev,
                hash=row_hash(prev, content),
            )
        )
        await self._s.flush()  # surface constraint errors here, inside the use case
