"""Audit append-only + hash chain, verify_chain().

``hash = SHA256(prev_hash || JCS(row content))``; the first row links to 32 zero bytes (02 §5,
05 §3.4). Changing, inserting or deleting a row in the middle breaks every later link, so
tampering is detectable (F4.4, Integrity). ``row_content`` / ``row_hash`` are the single
definition of what is hashed: ``append`` and ``verify_chain()`` (T-047) both use them.
Rows never hold usage data, passwords, e-mails or secrets (``models.AuditLog``).

1-year retention (T-046 D3): ``prune_before`` deletes the oldest rows and the caller appends an
``audit.retention_pruned`` row holding the ``seq`` and ``hash`` of the last deleted one. The chain then
starts at a row whose ``prev_hash`` is that hash: ``verify_chain`` and the page check accept it only
then, so cutting rows from the start without the anchor is still ``bad_genesis``.

Owner: SV-Server · Task: T-011 (append), T-012 (exists_since), T-046 (pruning), T-047 (verify_chain, API),
T-108 (child notices)
"""

from __future__ import annotations

import hashlib
import itertools
import uuid
from datetime import UTC, datetime
from typing import Any

from ogk_core.domain.clock import Clock
from ogk_core.protocol.canonical import jcs
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.heartbeat import CLOCK_TAMPER_AUDIT
from ogk_server.application.ingest_events import EVENT_QUOTA_AUDIT
from ogk_server.application.ports import (
    RETENTION_PRUNED,
    RETENTION_TARGET,
    Actor,
    AuditPage,
    AuditRow,
    ChainBreak,
    ChainReport,
    ChildNoticeRow,
    NotFound,
    PruneResult,
)
from ogk_server.application.profiles import PROFILE_UNBOUND
from ogk_server.infra.models import AUDIT_ACTOR_ROLES, AUDIT_TRIGGER_NAMES, AuditLog, Child, Device, DeviceProfile

GENESIS_HASH = b"\0" * 32
MAX_PAGE = 100  # rows per audit page (spec T-047 D4)
MAX_NOTICES = 50  # = ``ChildNoticesPage.entries`` (T-108)
DEVICE_NOTICES = (CLOCK_TAMPER_AUDIT, EVENT_QUOTA_AUDIT)  # imported from their writers: a rename cannot empty the list

JsonObject = dict[str, Any]


def row_content(row: AuditLog) -> JsonObject:
    """The hashed part of a stored row (everything except ``seq``, ``prev_hash`` and ``hash``)."""
    return _content(row.ts, row.actor_id, row.actor_role, row.ip, row.action, row.target, row.old_value, row.new_value)


def row_hash(prev_hash: bytes, content: JsonObject) -> bytes:
    return hashlib.sha256(prev_hash + jcs(content)).digest()


# What a hand-edited value raises on load or on hashing: a float (``jcs``), text that is not JSON
# (``JSONDecodeError`` is a ``ValueError``), a timestamp that does not parse. ``append`` never writes
# such a value, so the row was edited: report it, never crash (review #138 item 5).
_UNREADABLE = (TypeError, ValueError)


def hash_ok(row: AuditLog) -> bool:
    """``row`` still hashes to its ``hash``; False also when its content no longer hashes at all."""
    try:
        return row_hash(row.prev_hash, row_content(row)) == row.hash
    except _UNREADABLE:
        return False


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
    """State of one ``verify_chain`` pass: the intact prefix seen so far and the first break.

    ``start``: the hash the first row must link to: 32 zero bytes, or the anchor of the last pruning.
    """

    def __init__(self, start: bytes = GENESIS_HASH) -> None:
        self._start = start
        self._rows = 0
        self._first_seq: int | None = None
        self._last_seq: int | None = None
        self._last_hash: bytes | None = None
        self._broken: tuple[int, ChainBreak] | None = None

    def accept(self, row: AuditLog) -> bool:
        """Check ``row`` against the previous one; False (and the break is recorded) if it fails."""
        expected_prev = self._start if self._last_hash is None else self._last_hash
        if row.prev_hash != expected_prev:
            self._broken = (row.seq, "bad_genesis" if self._last_hash is None else "link_broken")
            return False
        if not hash_ok(row):
            self._broken = (row.seq, "hash_mismatch")
            return False
        self._rows += 1
        self._first_seq = row.seq if self._first_seq is None else self._first_seq
        self._last_seq, self._last_hash = row.seq, row.hash
        return True

    def unreadable(self, seq: int) -> None:
        """The row at ``seq`` holds a value that no longer loads: it was edited."""
        self._broken = (seq, "hash_mismatch")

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


def hidden_ip(actor: Actor, ip: str | None) -> str | None:
    """The parent's IP never reaches the child's view (PRIVACY.md §4), whoever calls the repository."""
    return None if actor.role == "child-view" else ip


OPERATOR_KEY = "operator"  # ``application.operator.operator_note``: the Linux user who ran the CLI
# Keys of a stored value the family never sees: the operator's user name (option C) and the internal
# refresh-token family id of ``token_reuse_detected`` (review #138), which means nothing to a parent.
HIDDEN_FROM_FAMILY = frozenset({OPERATOR_KEY, "family_id"})


def for_family(value: JsonObject | None) -> JsonObject | None:
    """A stored ``old_value``/``new_value`` as a family may see it: without ``HIDDEN_FROM_FAMILY`` keys.

    The family learns that the organization acted (``via = "cli"``), not which employee (spec T-047,
    option C, 2026-12-22). The stored row keeps every key: with the sudo log the operator name is the
    organization's internal accountability, and the hash chain covers the row as written.
    """
    if value is None or HIDDEN_FROM_FAMILY.isdisjoint(value):
        return value
    return {key: item for key, item in value.items() if key not in HIDDEN_FROM_FAMILY}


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
        walk = _ChainWalk(await self._start_hash())
        after: int | None = None  # no lower bound: a row forged with seq <= 0 is walked too (review #138 item 4)
        while True:
            stmt = select(AuditLog.seq).order_by(AuditLog.seq).limit(batch)
            if after is not None:
                stmt = stmt.where(AuditLog.seq > after)
            seqs = list((await self._s.scalars(stmt)).all())
            rows = await self._load(seqs)
            for seq in seqs:
                row = rows[seq]
                if row is None:
                    walk.unreadable(seq)
                    return walk.report()
                if not walk.accept(row):
                    return walk.report()
            self._forget_rows()
            if len(seqs) < batch:
                return walk.report()
            after = seqs[-1]

    async def _load(self, seqs: list[int]) -> dict[int, AuditLog | None]:
        """The rows with these ``seq``; ``None`` for one whose stored values no longer load.

        One query; row by row only when that query fails, to find which row it was.
        """
        if not seqs:
            return {}
        try:
            return {r.seq: r for r in await self._rows_with(seqs)}
        except _UNREADABLE:
            self._forget_rows()
        found: dict[int, AuditLog | None] = {}
        for seq in seqs:
            try:
                found[seq] = (await self._rows_with([seq]))[0]
            except _UNREADABLE:
                self._forget_rows()
                found[seq] = None
        return found

    async def _rows_with(self, seqs: list[int]) -> list[AuditLog]:
        return list((await self._s.scalars(select(AuditLog).where(AuditLog.seq.in_(seqs)))).all())

    def _forget_rows(self) -> None:
        """Drop loaded audit rows from the session: memory stays flat and nothing can flush them."""
        for obj in [o for o in self._s.identity_map.values() if isinstance(o, AuditLog)]:
            self._s.expunge(obj)

    async def prune_before(self, ts: datetime, limit: int) -> PruneResult:
        """Read the first ``limit`` rows by ``seq``, keep the prefix older than ``ts``, delete through its end.

        The newest row always stays, whatever its age: the anchor appended next must chain to a row that
        is still there, not to genesis (security review L1). It goes in the next round, after the anchor.
        """
        newest = select(func.max(AuditLog.seq)).scalar_subquery()
        stmt = select(AuditLog.seq, AuditLog.ts, AuditLog.hash).where(AuditLog.seq < newest)
        head = (await self._s.execute(stmt.order_by(AuditLog.seq).limit(limit))).all()
        prefix = list(itertools.takewhile(lambda row: row.ts < ts, head))
        if not prefix:
            return PruneResult(0, None, None)
        last = prefix[-1]
        done = delete(AuditLog).where(AuditLog.seq <= last.seq).execution_options(synchronize_session=False)
        await self._s.execute(done)
        return PruneResult(len(prefix), last.seq, last.hash)

    async def latest_prune(self) -> tuple[int, bytes] | None:
        """Parsed from the anchor's ``new_value``; an anchor that does not parse counts as none (fail closed).

        Filtered on ``target`` too, so the query walks ``ix_audit_log_target_seq`` (review #150).
        """
        anchors = (AuditLog.target == RETENTION_TARGET, AuditLog.action == RETENTION_PRUNED)
        stmt = select(AuditLog.new_value).where(*anchors).order_by(AuditLog.seq.desc())
        try:
            value = await self._s.scalar(stmt.limit(1))
            if value is None:
                return None
            seq, digest = value["through_seq"], bytes.fromhex(value["through_hash"])
        except (*_UNREADABLE, KeyError):
            return None
        if not isinstance(seq, int) or isinstance(seq, bool) or len(digest) != len(GENESIS_HASH):
            return None
        return seq, digest

    async def _start_hash(self) -> bytes:
        anchor = await self.latest_prune()
        return GENESIS_HASH if anchor is None else anchor[1]

    async def hash_of(self, seq: int) -> bytes | None:
        return await self._s.scalar(select(AuditLog.hash).where(AuditLog.seq == seq))

    async def missing_triggers(self) -> tuple[str, ...]:
        """The append-only triggers (D1) that are no longer on ``audit_log``, sorted; ``()`` when all are there."""
        dialect = self._s.get_bind().dialect.name
        if dialect == "sqlite":
            sql = "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'"
        else:
            sql = "SELECT tgname FROM pg_trigger WHERE tgrelid = 'audit_log'::regclass AND NOT tgisinternal"
        present = set((await self._s.scalars(text(sql))).all())
        return tuple(name for name in AUDIT_TRIGGER_NAMES[dialect] if name not in present)

    async def page_for_child(
        self, actor: Actor, child_id: uuid.UUID, before_seq: int | None = None, limit: int = 50
    ) -> AuditPage:
        """One page of the rows about a child, with the integrity of what is shown (F4.4, D2, D4).

        ``audit_log`` has no ``child_id``: a row belongs to the child when its target is
        ``child:<id>`` or ``device:<d>`` for a PC of the family (``_targets_of``). Keyset
        paging on ``seq`` (constant cost at any depth); one extra row only tells ``has_more``.
        """
        if not 1 <= limit <= MAX_PAGE:
            raise ValueError(f"limit must be 1..{MAX_PAGE}")
        targets = await self._targets_of(actor, child_id)
        seqs: list[int] = []
        for target in targets:  # one ordered index range per target (a sort over an IN list would read them all)
            stmt = select(AuditLog.seq).where(AuditLog.target == target).order_by(AuditLog.seq.desc()).limit(limit + 1)
            if before_seq is not None:
                stmt = stmt.where(AuditLog.seq < before_seq)
            seqs.extend((await self._s.scalars(stmt)).all())
        seqs = sorted(seqs, reverse=True)[: limit + 1]
        loaded = await self._load(seqs[:limit])
        shown = [row for seq in seqs[:limit] if (row := loaded[seq]) is not None]
        intact = len(shown) == len(loaded) and await self._links_ok(shown)  # an unreadable row was edited
        rows = tuple(
            AuditRow(
                r.seq,
                r.ts,
                r.actor_id,
                r.actor_role,
                hidden_ip(actor, r.ip),
                r.action,
                r.target,
                for_family(r.old_value),
                for_family(r.new_value),
            )
            for r in shown
        )
        self._forget_rows()
        return AuditPage(rows, has_more=len(seqs) > limit, chain_intact=intact)

    async def notices_for_child(
        self, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID, limit: int
    ) -> tuple[ChildNoticeRow, ...]:
        """The three codes are filtered in SQL, before ``LIMIT``: policy edits never push a notice out.

        One query per target, like ``page_for_child``, so each reads only that target's index range.
        ``seq`` only orders the two lists and stays here: its gaps would show other families' activity.
        """
        if not 1 <= limit <= MAX_NOTICES:
            raise ValueError(f"limit must be 1..{MAX_NOTICES}")
        bound_at = await self._bound_at(actor, device_id, child_id)
        this_pc = (AuditLog.target == f"device:{device_id}", AuditLog.action.in_(DEVICE_NOTICES))
        about_child = (AuditLog.target == f"child:{child_id}", AuditLog.action == PROFILE_UNBOUND)
        found: list[tuple[int, ChildNoticeRow]] = []
        for conditions in ((*this_pc, AuditLog.ts >= bound_at), about_child):
            stmt = select(AuditLog.seq, AuditLog.ts, AuditLog.action).where(*conditions)
            rows = await self._s.execute(stmt.order_by(AuditLog.seq.desc()).limit(limit))
            found.extend((row.seq, ChildNoticeRow(row.ts, row.action)) for row in rows)
        found.sort(key=lambda item: item[0], reverse=True)
        return tuple(notice for _, notice in found[:limit])

    async def _bound_at(self, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID) -> datetime:
        """When the child was bound to this active PC; ``NotFound`` if it is not, or for any other actor."""
        if actor.role != "child-view" or actor.child_id != child_id:
            raise NotFound
        stmt = (
            select(DeviceProfile.created_at)
            .join(Device, Device.id == DeviceProfile.device_id)
            .where(DeviceProfile.device_id == device_id, DeviceProfile.child_id == child_id, Device.status == "active")
        )
        bound_at = await self._s.scalar(stmt)
        if bound_at is None:
            raise NotFound
        return bound_at

    async def _targets_of(self, actor: Actor, child_id: uuid.UUID) -> list[str]:
        """``child:<id>`` and the ``device:<d>`` targets ``actor`` may see; ``NotFound`` unless it may see the child.

        A PC belongs to the family (T-084 §3.1) and T-094 deletes its ``device_profile`` rows on unbind
        or revoke, while the ``device`` row stays. So the parent sees every PC of the family, removed or
        shared ones included (review #138 B3); a child's own view only the PCs bound to it now.
        """
        if actor.role == "parent":
            owned = select(Child.id).where(Child.id == child_id, Child.parent_id == actor.id)
            devices = select(Device.id).where(Device.parent_id == actor.id)
        elif actor.role == "child-view" and actor.child_id == child_id:
            owned = select(Child.id).where(Child.id == child_id)
            devices = select(DeviceProfile.device_id).where(DeviceProfile.child_id == child_id)
        else:
            raise NotFound  # system and any other role: no read path (T-085 §3.10 item 2)
        if await self._s.scalar(owned) is None:
            raise NotFound
        found = (await self._s.scalars(devices)).all()
        return [f"child:{child_id}", *(f"device:{d}" for d in found)]

    async def _links_ok(self, shown: list[AuditLog]) -> bool:
        """Each shown row hashes to its ``hash`` and links to the rows just before and after it in ``seq``.

        One statement, so one consistent read even while rows are appended: per shown row, the
        ``hash`` of the row just before and the ``prev_hash`` of the row just after, each a primary
        key seek. Only those two columns of the neighbours are read (never their content, which may
        belong to another family).
        """
        if not shown:
            return True
        if not all(hash_ok(r) for r in shown):
            return False
        columns = []
        for r in shown:
            before = select(AuditLog.hash).where(AuditLog.seq < r.seq).order_by(AuditLog.seq.desc()).limit(1)
            after = select(AuditLog.prev_hash).where(AuditLog.seq > r.seq).order_by(AuditLog.seq).limit(1)
            columns += [before.scalar_subquery(), after.scalar_subquery()]
        found = (await self._s.execute(select(*columns))).one()
        start = await self._start_hash()
        return all(self._linked(r, found[2 * i], found[2 * i + 1], start) for i, r in enumerate(shown))

    @staticmethod
    def _linked(row: AuditLog, before: bytes | None, after: bytes | None, start: bytes) -> bool:
        """``before``/``after``: the neighbours' ``hash``/``prev_hash`` (``None``: no such row).

        ``start``: what the first row links to (genesis, or the anchor of the last pruning, T-046).
        """
        behind_ok = row.prev_hash == (start if before is None else before)
        ahead_ok = after is None or after == row.hash  # the newest row has no successor yet
        return behind_ok and ahead_ok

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
