"""Actor-scoped repositories (get_owned) against IDOR — see docs/04 §5.5.

SQLAlchemy adapters for the repository Protocols in ``application/ports.py``. Ownership is
checked *in the query* (``WHERE parent_id = actor.id``), so a row the actor may not see is never
loaded at all; "not yours" and "does not exist" are the same ``NotFound`` (→ 404, not 403).
There is deliberately no ``get(child_id)`` without an actor: it cannot be forgotten.
Repositories return plain records, never ORM rows, so use cases stay free of SQLAlchemy.

Owner: SV-Server · Task: T-006, T-011, T-012, T-020, T-040, T-041, T-044, T-047, T-050, T-094, T-095, T-110,
T-111
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from typing import Any, cast

from sqlalchemy import CursorResult, Select, and_, delete, exists, func, insert, literal, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Dialect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ogk_server.application.ports import (
    Actor,
    ChildListRow,
    ChildNames,
    ChildProfile,
    ChildRecord,
    CommandRecord,
    DeviceHealth,
    DeviceRecord,
    DeviceRow,
    DeviceSummary,
    EnrollCodeRecord,
    EventRow,
    FamilyBinding,
    NewCommand,
    NewPolicy,
    NewRequest,
    NotFound,
    PolicyRecord,
    RefreshTokenRecord,
    RemovalRecord,
    RenewablePolicy,
    RequestPending,
    RequestRecord,
    RollupEvent,
    StoredRequest,
    UsageTotal,
    VersionTaken,
)
from ogk_server.infra.models import (
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    Device,
    DeviceProfile,
    DeviceRemoval,
    EnrollCode,
    HistoryPurge,
    Parent,
    Policy,
    RefreshToken,
    UsageEvent,
    UTCDateTime,
)


class SqlChildRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_owned(self, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
        """The child if ``actor`` may see it (parent: own children; child-view: itself)."""
        stmt = select(Child.id, Child.parent_id).where(Child.id == child_id)
        if actor.role == "parent":
            stmt = stmt.where(Child.parent_id == actor.id)
        elif actor.role == "child-view":
            stmt = stmt.where(Child.id == actor.child_id)
        else:
            raise NotFound  # system and any other role read no child (no admin bypass, T-050)
        row = (await self._s.execute(stmt)).one_or_none()
        if row is None:
            raise NotFound  # 404, not 403: does not reveal that child_id exists
        return ChildRecord(id=row.id, parent_id=row.parent_id)

    async def lock(self, child_id: uuid.UUID, actor: Actor) -> bool:
        stmt = _lock_child_stmt(child_id)
        if actor.role == "parent":
            stmt = stmt.where(Child.parent_id == actor.id)
        elif actor.role != "system":
            raise NotFound
        return (await self._s.scalar(stmt)) is not None

    async def names_of(self, child_id: uuid.UUID, actor: Actor) -> ChildNames:
        """Child and owner names (encrypted), for the audit page; one join, scoped like ``get_owned``."""
        stmt = (
            select(Child.id, Child.display_name_enc, Parent.id.label("pid"), Parent.account_name_enc)
            .join(Parent, Parent.id == Child.parent_id)
            .where(Child.id == child_id)
        )
        if actor.role == "parent":
            stmt = stmt.where(Child.parent_id == actor.id)
        elif actor.role == "child-view":
            stmt = stmt.where(Child.id == actor.child_id)
        else:
            raise NotFound  # no admin / system read of a family's names
        row = (await self._s.execute(stmt)).one_or_none()
        if row is None:
            raise NotFound
        return ChildNames(row.id, row.display_name_enc, row.pid, row.account_name_enc)

    async def add(
        self, actor: Actor, child_id: uuid.UUID, display_name_enc: str, birth_year_enc: str, age_preset: str
    ) -> ChildRecord:
        """A child of the acting parent: ``parent_id`` is the actor's, never taken from the request.

        Both values arrive encrypted (``FieldCipher``, spec T-051): this is the only writer of a child row.
        """
        if actor.role != "parent" or actor.id is None:
            raise NotFound
        child = Child(
            id=child_id,
            parent_id=actor.id,
            display_name_enc=display_name_enc,
            birth_year_enc=birth_year_enc,
            age_preset=age_preset,
        )
        self._s.add(child)
        await self._s.flush()
        return ChildRecord(id=child.id, parent_id=child.parent_id)

    async def count_of(self, actor: Actor) -> int:
        if actor.role != "parent":
            raise NotFound
        return await self._s.scalar(select(func.count()).select_from(Child).where(Child.parent_id == actor.id)) or 0

    async def list_of(self, actor: Actor) -> list[ChildListRow]:
        if actor.role != "parent":
            raise NotFound
        waiting = (  # one index lookup per child of the parent (ix_child_request_child_id_status)
            select(func.count())
            .where(ChildRequest.child_id == Child.id, ChildRequest.status == "pending")
            .correlate(Child)
            .scalar_subquery()
            .label("waiting")
        )
        stmt = select(Child.id, Child.display_name_enc, Child.age_preset, waiting).where(Child.parent_id == actor.id)
        return [ChildListRow(r.id, r.display_name_enc, r.age_preset, r.waiting) for r in await self._s.execute(stmt)]

    async def delete(self, child_id: uuid.UUID, actor: Actor) -> bool:
        if actor.role != "parent":
            raise NotFound  # the operator deletes whole accounts, never one child
        return await _deleted(self._s, delete(Child).where(Child.id == child_id, Child.parent_id == actor.id)) == 1

    async def first_of_marked(self, parent_id: uuid.UUID, actor: Actor) -> uuid.UUID | None:
        _system_only(actor)
        stmt = select(Child.id).where(Child.parent_id == parent_id, Child.parent_id.in_(_marked_accounts()))
        return await self._s.scalar(stmt.order_by(Child.id).limit(1))

    async def delete_of_marked(self, child_id: uuid.UUID, actor: Actor) -> bool:
        _system_only(actor)
        stmt = delete(Child).where(Child.id == child_id, Child.parent_id.in_(_marked_accounts()))
        return await _deleted(self._s, stmt) == 1


def _marked_accounts() -> Select[uuid.UUID]:
    """Accounts whose deletion was requested (T-125): the only ones ``system`` may delete children of."""
    return select(Parent.id).where(Parent.deletion_requested_at.is_not(None))


class SqlDeviceRepo:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session
        self.revoked: set[uuid.UUID] = set()  # by this transaction; the UoW evicts them on commit (T-012)

    async def get_active(self, device_id: uuid.UUID) -> DeviceRecord | None:
        """Authenticate the device id of a verified access token: the device if it is ``active``."""
        stmt = select(Device.id, Device.parent_id, Device.status).where(
            Device.id == device_id, Device.status == "active"
        )
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else DeviceRecord(id=row.id, parent_id=row.parent_id, status=row.status)

    async def get_owned(self, device_id: uuid.UUID, actor: Actor) -> DeviceRecord:
        """An ``active`` device the parent owns; the ownership test is in the query."""
        if actor.role != "parent":
            raise NotFound  # the operator and a child-view send no commands (no admin bypass, T-050)
        stmt = select(Device.id, Device.parent_id, Device.status).where(
            Device.id == device_id, Device.status == "active", Device.parent_id == actor.id
        )
        row = (await self._s.execute(stmt)).one_or_none()
        if row is None:
            raise NotFound  # 404, not 403: does not reveal that device_id exists
        return DeviceRecord(id=row.id, parent_id=row.parent_id, status=row.status)

    async def add(
        self, parent_id: uuid.UUID, child_id: uuid.UUID, fingerprint_hash: str, agent_pubkey: bytes
    ) -> DeviceRecord:
        device = Device(parent_id=parent_id, fingerprint_hash=fingerprint_hash, agent_pubkey=agent_pubkey)
        self._s.add(device)
        await self._s.flush()
        number = await _free_pc_number(self._s, child_id)
        self._s.add(DeviceProfile(device_id=device.id, child_id=child_id, pc_number=number))
        await self._s.flush()
        return DeviceRecord(id=device.id, parent_id=device.parent_id, status=device.status)

    async def revoke_active_by_fingerprint(self, fingerprint_hash: str) -> uuid.UUID | None:
        """Reinstall: revoke the machine's active device (at most one, by the partial unique index)."""
        stmt = (
            update(Device)
            .where(Device.fingerprint_hash == fingerprint_hash, Device.status == "active")
            .values(status="revoked")
            .returning(Device.id)
        )
        replaced = (await self._s.execute(stmt.execution_options(synchronize_session="fetch"))).scalar_one_or_none()
        if replaced is not None:
            await self._revoked(replaced)
        return replaced

    async def list_all(self, actor: Actor) -> list[DeviceSummary]:
        if actor.role != "system":
            raise NotFound
        rows = await self._s.execute(select(Device.id, Device.status, Device.last_seen).order_by(Device.id))
        return [DeviceSummary(row.id, row.status, row.last_seen) for row in rows]

    async def of_parent(self, parent_id: uuid.UUID, actor: Actor) -> list[DeviceSummary]:
        if actor.role != "system":
            raise NotFound
        stmt = select(Device.id, Device.status, Device.last_seen).where(Device.parent_id == parent_id)
        return [
            DeviceSummary(row.id, row.status, row.last_seen) for row in await self._s.execute(stmt.order_by(Device.id))
        ]

    async def idle_before(self, cutoff: datetime, limit: int) -> list[uuid.UUID]:
        stmt = _idle_stmt(cutoff).order_by(Device.id).limit(limit)
        return list((await self._s.scalars(stmt)).all())

    async def is_idle(self, device_id: uuid.UUID, cutoff: datetime) -> bool:
        stmt = _idle_stmt(cutoff).where(Device.id == device_id)
        return (await self._s.scalar(stmt)) is not None

    async def lock_active(self, device_id: uuid.UUID) -> bool:
        return (await self._s.scalar(_lock_device_stmt(device_id))) is not None

    async def revoke(self, device_id: uuid.UUID, actor: Actor) -> bool:
        """Active → revoked, ownership checked in the UPDATE itself (04 §5.5). True if it changed."""
        stmt = update(Device).where(Device.id == device_id, Device.status == "active").values(status="revoked")
        if actor.role == "parent":
            stmt = stmt.where(Device.parent_id == actor.id)
        elif actor.role != "system":
            raise NotFound
        changed = await _changed_one(self._s, stmt)
        if changed:
            await self._revoked(device_id)
        return changed

    async def _revoked(self, device_id: uuid.UUID) -> None:
        """Every revoke path ends here: a status change does not cascade, so drop the join rows (T-094)."""
        await self._s.execute(delete(DeviceProfile).where(DeviceProfile.device_id == device_id))
        await self._s.execute(delete(DeviceRemoval).where(DeviceRemoval.device_id == device_id))
        await self._s.execute(delete(HistoryPurge).where(HistoryPurge.device_id == device_id))  # T-046
        self.revoked.add(device_id)

    async def record_heartbeat(
        self, device_id: uuid.UUID, seen_at: datetime, health: DeviceHealth
    ) -> DeviceHealth | None:
        """Read the old snapshot, then overwrite it (T-012).

        ``UPDATE … RETURNING`` gives the *new* values, not the old ones, hence SELECT then UPDATE.
        Safe from races: the write unit of work holds SQLite's write lock (``BEGIN IMMEDIATE``).
        """
        active = (Device.id == device_id, Device.status == "active")
        old = select(Device.agent_version, Device.last_flags, Device.last_seen).where(*active)
        row = (await self._s.execute(old)).one_or_none()
        if row is None:
            raise NotFound
        await self._s.execute(
            update(Device)
            .where(*active)
            .values(last_seen=seen_at, agent_version=health.agent_version, last_flags=sorted(health.flags))
        )
        if row.agent_version is None:
            return None  # first heartbeat: the columns are always written together
        return DeviceHealth(row.agent_version, frozenset(row.last_flags or ()), last_seen=row.last_seen)


def _idle_stmt(cutoff: datetime) -> Select[uuid.UUID]:
    """Active, no binding, silent since ``cutoff`` (never seen: counted from the latest removal)."""
    latest = (
        select(DeviceRemoval.device_id, func.max(DeviceRemoval.created_at).label("at"))
        .group_by(DeviceRemoval.device_id)
        .subquery()
    )
    bound = select(DeviceProfile.device_id).where(DeviceProfile.device_id == Device.id).exists()
    return (
        select(Device.id)
        .outerjoin(latest, latest.c.device_id == Device.id)
        .where(Device.status == "active", ~bound, func.coalesce(Device.last_seen, latest.c.at) <= cutoff)
    )


def _lock_child_stmt(child_id: uuid.UUID) -> Select[uuid.UUID]:
    """``SELECT … FOR NO KEY UPDATE`` on PostgreSQL; SQLite drops the clause (its write transaction is exclusive).

    Not ``FOR UPDATE``: that also blocks the ``FOR KEY SHARE`` of an FK check, so an upload holding its device
    row and inserting ``usage_event`` would deadlock with a clear holding the child (review #150).
    """
    return select(Child.id).where(Child.id == child_id).with_for_update(key_share=True)


def _lock_device_stmt(device_id: uuid.UUID) -> Select[uuid.UUID]:
    """``SELECT … FOR UPDATE`` on PostgreSQL; SQLite drops the clause (its write transaction is exclusive)."""
    return select(Device.id).where(Device.id == device_id, Device.status == "active").with_for_update()


async def _free_pc_number(session: AsyncSession, child_id: uuid.UUID) -> int:
    """The smallest number none of the child's PCs has (T-095 D3); a PC that left freed its own.

    No lock on the child: ``ClearChildHistory`` locks the child before its devices, pairing the other way
    round. SQLite writes are serial; elsewhere the unique constraint refuses the second of two pairings.
    """
    taken = set(await session.scalars(select(DeviceProfile.pc_number).where(DeviceProfile.child_id == child_id)))
    return next(number for number in range(1, len(taken) + 2) if number not in taken)


class SqlProfileRepo:
    """``device_profile`` (T-084 §3.1). Owner: SV-Server · Task: T-094, T-095"""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def list_of_family(self, actor: Actor) -> list[FamilyBinding]:
        if actor.role != "parent":
            raise NotFound
        stmt = (
            select(
                DeviceProfile.device_id,
                DeviceProfile.child_id,
                DeviceProfile.pc_number,
                Device.last_seen,
                Device.last_flags,
            )
            .join(Device, Device.id == DeviceProfile.device_id)
            .where(Device.parent_id == actor.id, Device.status == "active")
            .order_by(DeviceProfile.child_id, DeviceProfile.pc_number)
        )
        rows = await self._s.execute(stmt)
        return [
            FamilyBinding(r.device_id, r.child_id, r.pc_number, r.last_seen, tuple(r.last_flags or ())) for r in rows
        ]

    async def bound_children(self, device_id: uuid.UUID) -> tuple[uuid.UUID, ...]:
        stmt = (
            select(DeviceProfile.child_id)
            .join(Device, Device.id == DeviceProfile.device_id)
            .where(DeviceProfile.device_id == device_id, Device.status == "active")
            .order_by(DeviceProfile.child_id)
        )
        return tuple(await self._s.scalars(stmt))

    async def bind(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> bool:
        number = await _free_pc_number(self._s, child_id)
        same_family = (
            select(Device.id, Child.id, literal(now, UTCDateTime()), literal(number))
            .join(Child, Child.parent_id == Device.parent_id)
            .where(Device.id == device_id, Device.status == "active", Child.id == child_id)
        )
        return await _changed_one(
            self._s,
            insert(DeviceProfile).from_select(["device_id", "child_id", "created_at", "pc_number"], same_family),
        )

    async def unbind(self, device_id: uuid.UUID, child_id: uuid.UUID, actor: Actor) -> bool:
        owned = select(Device.id).where(Device.id == device_id, Device.status == "active")
        if actor.role == "parent":
            owned = owned.where(Device.parent_id == actor.id)
        elif actor.role != "system":
            raise NotFound
        stmt = delete(DeviceProfile).where(
            DeviceProfile.device_id == device_id, DeviceProfile.child_id == child_id, DeviceProfile.device_id.in_(owned)
        )
        return await _changed_one(self._s, stmt)

    async def record_versions(self, device_id: uuid.UUID, versions: Mapping[uuid.UUID, int]) -> None:
        for child_id, version in versions.items():
            await self._s.execute(
                update(DeviceProfile)
                .where(DeviceProfile.device_id == device_id, DeviceProfile.child_id == child_id)
                .values(last_policy_version=version)
            )

    async def bindings_of_parent(self, parent_id: uuid.UUID, actor: Actor) -> list[tuple[uuid.UUID, uuid.UUID]]:
        if actor.role != "system":
            raise NotFound
        stmt = (
            select(DeviceProfile.device_id, DeviceProfile.child_id)
            .join(Device, Device.id == DeviceProfile.device_id)
            .where(Device.parent_id == parent_id, Device.status == "active")
            .order_by(DeviceProfile.device_id, DeviceProfile.child_id)
        )
        return [(row.device_id, row.child_id) for row in await self._s.execute(stmt)]

    async def devices_of(self, child_id: uuid.UUID, actor: Actor) -> tuple[uuid.UUID, ...]:
        stmt = (
            select(DeviceProfile.device_id)
            .join(Device, Device.id == DeviceProfile.device_id)
            .where(DeviceProfile.child_id == child_id, Device.status == "active")
            .order_by(DeviceProfile.device_id)
        )
        if actor.role == "parent":
            stmt = stmt.where(Device.parent_id == actor.id)
        elif actor.role != "system":
            raise NotFound
        return tuple(await self._s.scalars(stmt))


class SqlRemovalRepo:
    """``device_removal`` (T-084 §3.10). Owner: SV-Server · Task: T-094, T-095"""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def open_of_family(self, actor: Actor) -> list[RemovalRecord]:
        if actor.role != "parent":
            raise NotFound
        stmt = (
            select(DeviceRemoval)
            .join(Device, Device.id == DeviceRemoval.device_id)
            .where(Device.parent_id == actor.id, Device.status == "active", DeviceRemoval.done_at.is_(None))
            .order_by(DeviceRemoval.created_at, DeviceRemoval.device_id, DeviceRemoval.child_id)
        )
        return [_removal_record(row) for row in await self._s.scalars(stmt)]

    async def upsert(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
        reset = {"created_at": now, "last_cmd_id": None, "last_issued_at": None, "rejected_at": None, "done_at": None}
        insert = postgresql.insert if self._s.get_bind().dialect.name == "postgresql" else sqlite.insert
        stmt = insert(DeviceRemoval).values(device_id=device_id, child_id=child_id, **reset)
        await self._s.execute(stmt.on_conflict_do_update(index_elements=["device_id", "child_id"], set_=reset))

    async def delete_pending(self, device_id: uuid.UUID, child_id: uuid.UUID) -> bool:
        stmt = delete(DeviceRemoval).where(
            DeviceRemoval.device_id == device_id, DeviceRemoval.child_id == child_id, DeviceRemoval.done_at.is_(None)
        )
        return await _changed_one(self._s, stmt)

    async def open_for_device(self, device_id: uuid.UUID) -> list[RemovalRecord]:
        stmt = (
            select(DeviceRemoval)
            .where(DeviceRemoval.device_id == device_id, DeviceRemoval.done_at.is_(None))
            .order_by(DeviceRemoval.created_at, DeviceRemoval.child_id)
        )
        return [_removal_record(row) for row in await self._s.scalars(stmt)]

    async def mint(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        old_cmd_id: uuid.UUID | None,
        new_cmd_id: uuid.UUID,
        now: datetime,
    ) -> bool:
        last = DeviceRemoval.last_cmd_id.is_(None) if old_cmd_id is None else DeviceRemoval.last_cmd_id == old_cmd_id
        stmt = (
            update(DeviceRemoval)
            .where(
                DeviceRemoval.device_id == device_id,
                DeviceRemoval.child_id == child_id,
                DeviceRemoval.done_at.is_(None),
                last,
            )
            .values(last_cmd_id=new_cmd_id, last_issued_at=now, rejected_at=None)
        )
        return await _changed_one(self._s, stmt)

    async def close(
        self, device_id: uuid.UUID, cmd_id: uuid.UUID, result: str, code: str, now: datetime
    ) -> RemovalRecord | None:
        if result == "done":
            values: dict[str, Any] = {"done_at": now}
        else:  # a refused command is never sent again; only a refusal other than "expired" waits (D3)
            values = {"last_cmd_id": None, "last_issued_at": None, "rejected_at": None if code == "expired" else now}
        stmt = (
            update(DeviceRemoval)
            .where(
                DeviceRemoval.device_id == device_id,
                DeviceRemoval.last_cmd_id == cmd_id,
                DeviceRemoval.done_at.is_(None),
            )
            .values(**values)
            .returning(DeviceRemoval)
        )
        row = (await self._s.execute(stmt.execution_options(synchronize_session="fetch"))).scalar_one_or_none()
        return None if row is None else _removal_record(row)

    async def clear_wait(self, device_id: uuid.UUID) -> None:
        await self._s.execute(
            update(DeviceRemoval)
            .where(DeviceRemoval.device_id == device_id, DeviceRemoval.done_at.is_(None))
            .values(rejected_at=None)
        )

    async def open_count(self, device_id: uuid.UUID) -> int:
        stmt = select(func.count()).where(DeviceRemoval.device_id == device_id, DeviceRemoval.done_at.is_(None))
        return int(await self._s.scalar(stmt) or 0)


def _removal_record(row: DeviceRemoval) -> RemovalRecord:
    return RemovalRecord(
        row.device_id, row.child_id, row.created_at, row.last_cmd_id, row.last_issued_at, row.rejected_at, row.done_at
    )


class SqlEnrollCodeRepo:
    """Looked up by ``SHA256(code)`` only; the plain pairing code never reaches the database."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, code_hash: str, child_id: uuid.UUID, created_at: datetime, expires_at: datetime) -> None:
        self._s.add(EnrollCode(code_hash=code_hash, child_id=child_id, created_at=created_at, expires_at=expires_at))
        await self._s.flush()

    async def get(self, code_hash: str) -> EnrollCodeRecord | None:
        stmt = (
            select(
                EnrollCode.code_hash, EnrollCode.child_id, Child.parent_id, EnrollCode.expires_at, EnrollCode.used_at
            )
            .join(Child, Child.id == EnrollCode.child_id)
            .where(EnrollCode.code_hash == code_hash)
        )
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else EnrollCodeRecord(*row)

    async def mark_used(self, code_hash: str, used_at: datetime) -> bool:
        """Single use: of two concurrent callers only one matches ``used_at IS NULL`` (rowcount 1)."""
        stmt = update(EnrollCode).where(EnrollCode.code_hash == code_hash, EnrollCode.used_at.is_(None))
        return await _changed_one(self._s, stmt.values(used_at=used_at))

    async def delete_unused_of_parent(self, parent_id: uuid.UUID, actor: Actor) -> int:
        if actor.role != "system":
            raise NotFound
        family = select(Child.id).where(Child.parent_id == parent_id)
        return await _deleted(
            self._s, delete(EnrollCode).where(EnrollCode.child_id.in_(family), EnrollCode.used_at.is_(None))
        )

    async def delete_unused_of_child(self, child_id: uuid.UUID, actor: Actor) -> int:
        if actor.role != "parent":
            raise NotFound
        owned = select(Child.id).where(Child.id == child_id, Child.parent_id == actor.id)
        return await _deleted(
            self._s, delete(EnrollCode).where(EnrollCode.child_id.in_(owned), EnrollCode.used_at.is_(None))
        )


class SqlRefreshTokenRepo:
    """Looked up by ``SHA256(token)`` only; the plain token never reaches the database."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, token_hash: str, device_id: uuid.UUID, family_id: uuid.UUID, expires_at: datetime) -> None:
        self._s.add(
            RefreshToken(token_hash=token_hash, device_id=device_id, family_id=family_id, expires_at=expires_at)
        )
        await self._s.flush()

    async def get(self, token_hash: str) -> RefreshTokenRecord | None:
        row = await self._s.get(RefreshToken, token_hash)
        if row is None:
            return None
        return RefreshTokenRecord(row.token_hash, row.device_id, row.family_id, row.expires_at, row.used)

    async def mark_used(self, token_hash: str) -> bool:
        """Single use: of two concurrent callers only one matches ``used = false`` (rowcount 1)."""
        stmt = update(RefreshToken).where(RefreshToken.token_hash == token_hash, RefreshToken.used.is_(False))
        return await _changed_one(self._s, stmt.values(used=True))

    async def delete_of_device(self, device_id: uuid.UUID) -> int:
        stmt = delete(RefreshToken).where(RefreshToken.device_id == device_id)
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        await self._s.execute(update(RefreshToken).where(RefreshToken.family_id == family_id).values(used=True))

    async def purge_expired(self, now: datetime, limit: int) -> int:
        """Batch through the ``expires_at`` index; SQLite has no ``DELETE … LIMIT`` by default."""
        batch = select(RefreshToken.token_hash).where(RefreshToken.expires_at <= now).limit(limit)
        stmt = delete(RefreshToken).where(RefreshToken.token_hash.in_(batch))
        result = cast(CursorResult[Any], await self._s.execute(stmt.execution_options(synchronize_session=False)))
        return result.rowcount


class SqlPolicyRepo:
    """Signed policies; the actor scope is part of every query, like ``SqlChildRepo`` (04 §5.5)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def latest_version(self, child_id: uuid.UUID, actor: Actor) -> int:
        stmt = _scoped(select(func.max(Policy.version)), child_id, actor)
        return (await self._s.execute(stmt)).scalar_one() or 0

    async def latest(self, child_id: uuid.UUID, actor: Actor) -> PolicyRecord | None:
        """``ORDER BY version DESC LIMIT 1`` on the ``UNIQUE(child_id, version)`` index."""
        stmt = select(Policy.version, Policy.body, Policy.signature, Policy.kid)
        stmt = _scoped(stmt, child_id, actor).order_by(Policy.version.desc()).limit(1)
        row = (await self._s.execute(stmt)).one_or_none()
        return None if row is None else PolicyRecord(row.version, row.body, row.signature, row.kid)

    async def _require_writer(self, actor: Actor, child_id: uuid.UUID) -> None:
        if actor.role == "system":
            return
        owner = await self._s.scalar(select(Child.parent_id).where(Child.id == child_id))
        if actor.role != "parent" or owner is None or owner != actor.id:
            raise NotFound

    async def add(self, actor: Actor, child: ChildRecord, policy: NewPolicy) -> None:
        """Insert one row; ``VersionTaken`` if ``(child_id, version)`` already exists.

        Only the child's own parent, or ``system`` (policy renewal), may add: anyone else is ``NotFound``
        (04 §5.5). The owner is read from the database, not from the ``ChildRecord`` the caller passed,
        so a record built by hand cannot write for another family.

        The insert runs in a savepoint, so after a failure the outer transaction is still usable
        (PostgreSQL aborts it otherwise). Any other integrity error (a bad row) is re-raised.
        """
        await self._require_writer(actor, child.id)
        row = Policy(
            id=policy.id,
            child_id=child.id,
            version=policy.version,
            body=policy.body,
            signature=policy.signature,
            kid=policy.kid,
            issued_at=policy.issued_at,
            expires_at=policy.expires_at,
            created_by=policy.created_by,
        )
        try:
            async with self._s.begin_nested():
                self._s.add(row)
                await self._s.flush()
        except IntegrityError:
            taken = await self._s.scalar(
                select(Policy.id).where(Policy.child_id == child.id, Policy.version == policy.version)
            )
            if taken is None:
                raise
            raise VersionTaken from None

    async def expiring(self, before: datetime, actor: Actor, limit: int) -> list[RenewablePolicy]:
        """The latest row of every child, kept if it expires before ``before``; for the system actor only."""
        if actor.role != "system":
            raise NotFound
        newest = select(Policy.child_id, func.max(Policy.version).label("version")).group_by(Policy.child_id).subquery()
        stmt = (
            select(Policy.version, Policy.body, Policy.created_by, Child.id, Child.parent_id)
            .join(newest, and_(Policy.child_id == newest.c.child_id, Policy.version == newest.c.version))
            .join(Child, Child.id == Policy.child_id)
            .where(Policy.expires_at < before)
            .order_by(Policy.expires_at, Policy.child_id)
            .limit(limit)
        )
        rows = (await self._s.execute(stmt)).all()
        return [RenewablePolicy(ChildRecord(r.id, r.parent_id), r.version, r.body, r.created_by) for r in rows]


class SqlEventRepo:
    """Usage events: one ``INSERT … ON CONFLICT (eid) DO NOTHING RETURNING eid`` per chunk (T-040)."""

    CHUNK = 500  # 500 rows × 8 columns = 4 000 parameters, under SQLite's 32 766

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    @staticmethod
    def insert_statement(dialect: Dialect, values: list[dict[str, Any]]) -> Any:
        """The idempotent insert for ``dialect`` (SQLite or PostgreSQL); atomic per row on both."""
        insert = postgresql.insert if dialect.name == "postgresql" else sqlite.insert
        stmt = insert(UsageEvent).values(values)
        return stmt.on_conflict_do_nothing(index_elements=["eid"]).returning(UsageEvent.eid)

    async def add_new(self, rows: Sequence[EventRow], actor: Actor) -> set[uuid.UUID]:
        """Insert rows with a new ``eid``; return those. Only the child-view actor's own child (04 §5.5)."""
        if actor.role != "child-view" or any(r.child_id != actor.child_id for r in rows):
            raise NotFound
        dialect = self._s.get_bind().dialect
        inserted: set[uuid.UUID] = set()
        for start in range(0, len(rows), self.CHUNK):
            values = [_event_values(r) for r in rows[start : start + self.CHUNK]]
            result = await self._s.execute(self.insert_statement(dialect, values))
            inserted.update(result.scalars())
        return inserted

    async def existing(self, eids: Sequence[uuid.UUID]) -> set[uuid.UUID]:
        """The ``eid``s among ``eids`` that are already stored."""
        found: set[uuid.UUID] = set()
        for start in range(0, len(eids), self.CHUNK):
            stmt = select(UsageEvent.eid).where(UsageEvent.eid.in_(eids[start : start + self.CHUNK]))
            found.update((await self._s.execute(stmt)).scalars())
        return found


def _event_values(row: EventRow) -> dict[str, Any]:
    return {
        "eid": row.eid,
        "ts": row.ts,
        "device_id": row.device_id,
        "child_id": row.child_id,
        "type": row.type,
        "subject": row.subject,
        "duration_sec": row.duration_sec,
        "policy_id": row.policy_id,
    }


EVENT_CHUNK = 1_000  # rows per chunk of SqlRollupRepo.events: a few ms of loop time each


class SqlRollupRepo:
    """Reads ``usage_event`` and rewrites ``daily_rollup`` for the rollup worker: ``system`` only (T-041)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def children_with_events(self, since: datetime, actor: Actor) -> list[uuid.UUID]:
        _system_only(actor)
        stmt = select(UsageEvent.child_id).where(UsageEvent.ts >= since).distinct().order_by(UsageEvent.child_id)
        return list((await self._s.execute(stmt)).scalars())

    async def policy_tz(self, child_id: uuid.UUID, actor: Actor) -> str | None:
        _system_only(actor)
        stmt = select(Policy.body).where(Policy.child_id == child_id).order_by(Policy.version.desc()).limit(1)
        body = (await self._s.execute(stmt)).scalar_one_or_none()
        tz = body.get("tz") if isinstance(body, dict) else None
        return tz if isinstance(tz, str) else None

    async def events(self, child_id: uuid.UUID, start: datetime, end: datetime, actor: Actor) -> list[RollupEvent]:
        """``start <= ts < end`` through ``ix_usage_event_child_id_ts``, read in chunks.

        Turning rows into Python objects runs on the event loop: 270k rows in one go stalled it about
        0.7 s (measured), so each chunk ends with a yield and heartbeats are served in between.
        """
        _system_only(actor)
        stmt = (
            select(UsageEvent.ts, UsageEvent.type, UsageEvent.subject, UsageEvent.duration_sec)
            .where(UsageEvent.child_id == child_id, UsageEvent.ts >= start, UsageEvent.ts < end)
            .order_by(UsageEvent.ts)
        )
        rows: list[RollupEvent] = []
        result = await self._s.stream(stmt)
        async for chunk in result.partitions(EVENT_CHUNK):
            rows.extend(RollupEvent(r.ts, r.type, r.subject, r.duration_sec) for r in chunk)
            await asyncio.sleep(0)
        return rows

    async def replace(
        self,
        child_id: uuid.UUID,
        first: date,
        last: date,
        totals: Mapping[tuple[date, str, str], tuple[int, int]],
        actor: Actor,
    ) -> None:
        """Delete the window's rows, insert the recomputed ones; the caller's transaction makes it atomic."""
        _system_only(actor)
        gone = delete(DailyRollup).where(
            DailyRollup.child_id == child_id, DailyRollup.day >= first, DailyRollup.day <= last
        )
        await self._s.execute(gone.execution_options(synchronize_session=False))
        rows = [
            {"child_id": child_id, "day": day, "type": type_, "subject": subject, "total_sec": sec, "count": count}
            for (day, type_, subject), (sec, count) in totals.items()
        ]
        if rows:
            await self._s.execute(insert(DailyRollup), rows)


class SqlReportRepo:
    """Read side of the parent report. Every method first proves the actor may see the child (404 otherwise)."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def totals(
        self, child_id: uuid.UUID, first: date, last: date, types: frozenset[str], actor: Actor
    ) -> list[UsageTotal]:
        """Range scan of the primary key ``(child_id, day, type, subject)``: small, whatever the history."""
        await self._owned(child_id, actor)
        stmt = select(
            DailyRollup.day, DailyRollup.type, DailyRollup.subject, DailyRollup.total_sec, DailyRollup.count
        ).where(
            DailyRollup.child_id == child_id,
            DailyRollup.day >= first,
            DailyRollup.day <= last,
            DailyRollup.type.in_(sorted(types)),
        )
        return [UsageTotal(*row) for row in await self._s.execute(stmt)]

    async def pending_requests(self, child_id: uuid.UUID, limit: int, actor: Actor) -> list[RequestRecord]:
        await self._owned(child_id, actor)
        stmt = (
            select(ChildRequest)
            .where(ChildRequest.child_id == child_id, ChildRequest.status == "pending")
            .order_by(ChildRequest.created_at, ChildRequest.eid)
            .limit(limit)
        )
        rows = await self._s.scalars(stmt)
        return [RequestRecord(r.eid, r.kind, r.subject, r.minutes, r.reason, r.status, r.created_at) for r in rows]

    async def devices(self, child_id: uuid.UUID, actor: Actor) -> list[DeviceRow]:
        await self._owned(child_id, actor)
        stmt = (
            select(
                Device.id,
                Device.hostname_enc,
                Device.last_seen,
                DeviceProfile.last_policy_version,
                Device.last_flags,
                DeviceProfile.pc_number,
            )
            .join(DeviceProfile, DeviceProfile.device_id == Device.id)
            .where(DeviceProfile.child_id == child_id, Device.status == "active")
            .order_by(DeviceProfile.pc_number)
        )
        return [
            DeviceRow(r.id, r.hostname_enc, r.last_seen, r.last_policy_version, tuple(r.last_flags or ()), r.pc_number)
            for r in await self._s.execute(stmt)
        ]

    async def profile(self, child_id: uuid.UUID, actor: Actor) -> ChildProfile:
        stmt = select(Child.display_name_enc).where(Child.id == child_id)
        stmt = _owned_child(stmt, actor)
        name = (await self._s.execute(stmt)).scalar_one_or_none()
        if name is None:
            raise NotFound
        return ChildProfile(name)

    async def _owned(self, child_id: uuid.UUID, actor: Actor) -> None:
        stmt = _owned_child(select(Child.id).where(Child.id == child_id), actor)
        if (await self._s.execute(stmt)).first() is None:
            raise NotFound  # not yours and does not exist look the same (404)


def _scoped[T](stmt: Select[T], child_id: uuid.UUID, actor: Actor) -> Select[T]:
    """Policies of ``child_id`` that ``actor`` may see; a child out of scope simply has none."""
    stmt = stmt.where(Policy.child_id == child_id)
    if actor.role == "parent":
        return stmt.where(Policy.child_id.in_(select(Child.id).where(Child.parent_id == actor.id)))
    if actor.role == "child-view":
        return stmt.where(Policy.child_id == actor.child_id)
    raise NotFound  # no admin branch: the operator gets no children's data (spec T-085 §3.10 item 2)


async def _changed_one(session: AsyncSession, stmt: Any) -> bool:
    """Run an UPDATE (ORM objects in the session are refreshed) and say whether one row changed."""
    result = cast(CursorResult[Any], await session.execute(stmt.execution_options(synchronize_session="fetch")))
    return result.rowcount == 1


async def _deleted(session: AsyncSession, stmt: Any) -> int:
    """Run a DELETE without syncing ORM objects (the use case holds none) and return the row count."""
    result = cast(CursorResult[Any], await session.execute(stmt.execution_options(synchronize_session=False)))
    return result.rowcount


def _command_record(row: Command) -> CommandRecord:
    return CommandRecord(
        id=row.id,
        device_id=row.device_id,
        child_id=row.child_id,
        kind=row.kind,
        args=dict(row.args),
        created_by=row.created_by,
        actor_display_enc=row.actor_display_enc,
        created_at=row.created_at,
        not_after=row.not_after,
        status=row.status,
        result=row.result,
        code=row.code,
        acked_at=row.acked_at,
    )


class SqlCommandRepo:
    """Urgent commands (T-044). Every query carries the device id, so no row of another device is reachable."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, device: DeviceRecord, command: NewCommand) -> None:
        self._s.add(
            Command(
                id=command.id,
                device_id=device.id,
                child_id=command.child_id,
                kind=command.kind,
                args=command.args,
                created_by=command.created_by,
                actor_display_enc=command.actor_display_enc,
                created_at=command.created_at,
                not_after=command.not_after,
            )
        )
        await self._s.flush()

    async def pending_for_device(self, device_id: uuid.UUID, now: datetime, limit: int) -> list[CommandRecord]:
        """Only for a child still bound to the PC: an unbinding cancels what was queued for it (review #140)."""
        bound = (
            select(DeviceProfile.child_id)
            .where(DeviceProfile.device_id == Command.device_id, DeviceProfile.child_id == Command.child_id)
            .exists()
        )
        stmt = (
            select(Command)
            .where(Command.device_id == device_id, Command.status == "pending", Command.not_after > now, bound)
            .order_by(Command.created_at, Command.id)
            .limit(limit)
        )
        return [_command_record(row) for row in (await self._s.execute(stmt)).scalars()]

    async def expire_pending(self, device_id: uuid.UUID, child_id: uuid.UUID) -> int:
        stmt = (
            update(Command)
            .where(Command.device_id == device_id, Command.child_id == child_id, Command.status == "pending")
            .values(status="expired")
        )
        return cast(CursorResult[Any], await self._s.execute(stmt)).rowcount

    async def ack(self, cmd_id: uuid.UUID, device_id: uuid.UUID, result: str, code: str, now: datetime) -> bool:
        stmt = (
            update(Command)
            .where(Command.id == cmd_id, Command.device_id == device_id, Command.status != "acked")
            .values(status="acked", result=result, code=code, acked_at=now)
        )
        return await _changed_one(self._s, stmt)

    async def get_owned(self, cmd_id: uuid.UUID, device: DeviceRecord) -> CommandRecord:
        stmt = select(Command).where(Command.id == cmd_id, Command.device_id == device.id)
        row = (await self._s.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise NotFound
        return _command_record(row)


def stored_request(row: ChildRequest) -> StoredRequest:
    return StoredRequest(
        eid=row.eid,
        child_id=row.child_id,
        device_id=row.device_id,
        kind=row.kind,
        subject=row.subject,
        minutes=row.minutes,
        reason=row.reason,
        status=row.status,
        created_at=row.created_at,
        decided_at=row.decided_at,
        decision_code=row.decision_code,
        cmd_id=row.cmd_id,
        notice_cmd_id=row.notice_cmd_id,
    )


class SqlRequestRepo:
    """Child requests (NT3, T-048). Parents reach a row only through their own child; workers are ``system``."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, device: DeviceRecord, request: NewRequest) -> tuple[bool, StoredRequest]:
        """Insert in a savepoint, so a collision leaves the outer transaction usable (PostgreSQL aborts it)."""
        row = ChildRequest(
            eid=request.eid,
            child_id=request.child_id,
            device_id=device.id,
            kind=request.kind,
            subject=request.subject,
            minutes=request.minutes,
            reason=request.reason,
            created_at=request.created_at,
        )
        try:
            async with self._s.begin_nested():
                self._s.add(row)
                await self._s.flush()
        except IntegrityError:
            stored = await self._s.get(ChildRequest, request.eid, populate_existing=True)
            if stored is not None:
                return False, stored_request(stored)
            if request.kind == "more_time" and await self.count_pending(request.child_id, "more_time"):
                raise RequestPending from None
            raise  # any other bad row
        return True, stored_request(row)

    async def count_pending(self, child_id: uuid.UUID, kind: str) -> int:
        stmt = select(func.count()).where(
            ChildRequest.child_id == child_id, ChildRequest.kind == kind, ChildRequest.status == "pending"
        )
        return await self._s.scalar(stmt) or 0

    async def pending_more_time(self, child_id: uuid.UUID) -> StoredRequest | None:
        stmt = select(ChildRequest).where(
            ChildRequest.child_id == child_id, ChildRequest.kind == "more_time", ChildRequest.status == "pending"
        )
        row = (await self._s.execute(stmt)).scalar_one_or_none()
        return None if row is None else stored_request(row)

    async def get_owned(self, child_id: uuid.UUID, request_id: uuid.UUID, actor: Actor) -> StoredRequest:
        if actor.role != "parent":
            raise NotFound  # a child-view or the operator decides nothing (no admin bypass, T-050)
        stmt = select(ChildRequest).where(
            ChildRequest.eid == request_id,
            ChildRequest.child_id == child_id,
            ChildRequest.child_id.in_(select(Child.id).where(Child.parent_id == actor.id)),
        )
        row = (await self._s.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise NotFound  # another family's, another child's, or unknown: the same 404
        return stored_request(row)

    async def decide(
        self, request_id: uuid.UUID, status: str, code: str, cmd_id: uuid.UUID | None, now: datetime
    ) -> bool:
        stmt = (
            update(ChildRequest)
            .where(ChildRequest.eid == request_id, ChildRequest.status == "pending")
            .values(status=status, decision_code=code, cmd_id=cmd_id, decided_at=now)
        )
        return await _changed_one(self._s, stmt)

    async def due_for_expiry(
        self, actor: Actor, more_time_before: datetime, wrong_block_before: datetime, limit: int
    ) -> list[StoredRequest]:
        _system_only(actor)
        stmt = (
            select(ChildRequest)
            .where(
                ChildRequest.status == "pending",
                ((ChildRequest.kind == "more_time") & (ChildRequest.created_at <= more_time_before))
                | ((ChildRequest.kind == "wrong_block") & (ChildRequest.created_at <= wrong_block_before)),
            )
            .order_by(ChildRequest.created_at, ChildRequest.eid)
            .limit(limit)
        )
        return [stored_request(row) for row in (await self._s.execute(stmt)).scalars()]

    async def undelivered_approvals(self, actor: Actor, before: datetime, limit: int) -> list[StoredRequest]:
        _system_only(actor)
        stmt = (
            select(ChildRequest)
            .join(Command, Command.id == ChildRequest.cmd_id)
            .where(
                ChildRequest.status == "approved",
                ChildRequest.notice_cmd_id.is_(None),
                Command.kind == "add_minutes",
                Command.status != "acked",  # "pending", or "expired" by an unbinding (T-112)
                Command.not_after < before,
                Command.device_id.in_(select(Device.id).where(Device.status == "active")),
                # the PC still serves the child (T-094): an unbound child is never rescanned (review #142)
                exists().where(
                    DeviceProfile.device_id == Command.device_id, DeviceProfile.child_id == ChildRequest.child_id
                ),
            )
            .order_by(ChildRequest.decided_at, ChildRequest.eid)
            .limit(limit)
        )
        return [stored_request(row) for row in (await self._s.execute(stmt)).scalars()]

    async def mark_notice(self, request_id: uuid.UUID, cmd_id: uuid.UUID) -> bool:
        stmt = (
            update(ChildRequest)
            .where(ChildRequest.eid == request_id, ChildRequest.notice_cmd_id.is_(None))
            .values(notice_cmd_id=cmd_id)
        )
        return await _changed_one(self._s, stmt)


def _system_only(actor: Actor) -> None:
    """The rollup reads every family's events: no request path may call it (like ``PolicyRepo.expiring``)."""
    if actor.role != "system":
        raise NotFound


def _owned_child[T](stmt: Select[T], actor: Actor) -> Select[T]:
    """Restrict a query on ``child`` to what ``actor`` may see (parent: own children; child-view: itself)."""
    if actor.role == "parent":
        return stmt.where(Child.parent_id == actor.id)
    if actor.role == "child-view":
        return stmt.where(Child.id == actor.child_id)
    raise NotFound  # system and any other role read no child's report (no admin bypass, T-050)
