"""``ExportChild``: everything the server holds about one child, as one JSON file (F3.4, spec T-125 §3 B).

The small parts are read and decrypted first, then the audit row ``child.data_exported`` is committed,
then the text is produced piece by piece: an error before the first byte is an ordinary error answer.
The three long lists are read in pages, each in its own short read transaction, and nothing is yielded
inside one: a slow download never holds a database snapshot open (SQLite could not shorten its WAL file).

``"complete": true`` is the last key. A download that stopped midway is not valid JSON, and it is ``false``
when an audit row was altered in the database: an unreadable one is missing from the list.

A fixed list of fields, never a dump of rows: no signature, hash, key, fingerprint or other child's data.

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import (
    Actor,
    AuditRow,
    EncryptedColumn,
    ExportCommand,
    ExportEvent,
    FieldCipher,
    StoredRequest,
    UnitOfWork,
    UsageTotal,
)

EXPORT_FORMAT = "ogk-child-export/1"
DATA_EXPORTED = "child.data_exported"
PAGE = 1_000  # rows of daily totals and events per read transaction
AUDIT_PAGE = 100  # the most ``AuditRepo.page_for_child`` gives

Json = dict[str, Any]


class ExportChild:
    def __init__(self, uow: UnitOfWork, reader: UnitOfWork, cipher: FieldCipher, clock: Clock, page: int = PAGE):
        """``reader``: a read-only unit of work, so a long export never waits for or holds the write lock."""
        self._uow, self._reader = uow, reader
        self._cipher = cipher
        self._clock = clock
        self._page = page

    async def __call__(self, actor: Actor, child_id: uuid.UUID, ip: str | None) -> AsyncIterator[str]:
        """The file's text in pieces; ``NotFound`` (404, nothing written) unless ``actor`` is the child's parent."""
        head, pc_numbers = await self._head(actor, child_id)
        async with self._uow as uow:
            await uow.children.get_owned(child_id, actor)
            await uow.audit.append(actor, ip, DATA_EXPORTED, f"child:{child_id}")
            await uow.commit()
        return self._text(actor, child_id, head, pc_numbers)

    async def _head(self, actor: Actor, child_id: uuid.UUID) -> tuple[Json, dict[uuid.UUID, int]]:
        now = self._clock.wall()
        async with self._reader as r:
            profile = await r.exports.profile(child_id, actor)
            devices = await r.exports.devices(child_id, actor)
            policy = await r.policies.latest(child_id, actor)
            versions = await r.exports.policy_versions(child_id, actor)
            requests = await r.exports.requests(child_id, actor)
            commands = await r.exports.commands(child_id, actor)
        head = {
            "format": EXPORT_FORMAT,
            "exported_at": _utc(now),
            "child": {
                "name": self._cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child_id, profile.name_enc),
                "birth_year": int(
                    self._cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, child_id, profile.birth_year_enc)
                ),
                "age_group": profile.age_preset,
            },
            "devices": [
                {
                    "pc": d.pc_number,
                    "bound_since": _utc(d.bound_since),
                    "last_seen": _utc(d.last_seen),
                    "agent_version": d.agent_version,
                    "warnings": list(d.flags),
                }
                for d in devices
            ],
            "policy": None if policy is None else policy.body,
            "policy_versions": [{"version": version, "issued_at": _utc(at)} for version, at in versions],
            "requests": [_request(r) for r in requests],
            "commands": [_command(c, now) for c in commands],
        }
        return head, {d.device_id: d.pc_number for d in devices}

    async def _text(
        self, actor: Actor, child_id: uuid.UUID, head: Json, pc_numbers: dict[uuid.UUID, int]
    ) -> AsyncIterator[str]:
        audit_intact = True

        async def totals(after: UsageTotal | None) -> tuple[list[UsageTotal], bool]:
            async with self._reader as r:
                rows = await r.exports.totals_page(child_id, after, self._page, actor)
            return rows, len(rows) == self._page

        async def events(after: ExportEvent | None) -> tuple[list[ExportEvent], bool]:
            async with self._reader as r:
                rows = await r.exports.events_page(child_id, after, self._page, actor)
            return rows, len(rows) == self._page

        async def audit(after: AuditRow | None) -> tuple[list[AuditRow], bool]:
            nonlocal audit_intact
            before = None if after is None else after.seq
            async with self._reader as r:
                shown = await r.audit.page_for_child(actor, child_id, before, AUDIT_PAGE)
            audit_intact = audit_intact and shown.chain_intact
            return list(shown.rows), shown.has_more  # a page can be short: unreadable rows are left out

        yield _dumps(head)[:-1]  # without its closing brace
        async for piece in _list("daily_totals", totals, _total):
            yield piece
        async for piece in _list("events", events, lambda e: _event(e, pc_numbers)):
            yield piece
        async for piece in _list("audit", audit, _audit):
            yield piece
        yield f',\n"complete": {_dumps(audit_intact)}}}\n'


async def _list[Row](
    key: str, read: Callable[[Row | None], Awaitable[tuple[list[Row], bool]]], show: Callable[[Row], Json]
) -> AsyncIterator[str]:
    """``,"key": [ … ]``, one row per line. ``read`` gives the page after the last row seen, and whether more follow."""
    yield f',\n"{key}": ['
    last: Row | None = None
    while True:
        rows, more = await read(last)
        if rows:
            yield ("" if last is None else ",") + _lines(show(row) for row in rows)
            last = rows[-1]
        if not more:
            break
        if not rows:
            raise RuntimeError(f"{key}: no readable row to continue from")  # the file ends unfinished
    yield "]"


def _lines(rows: Iterable[Json]) -> str:
    return "\n" + ",\n".join(_dumps(row) for row in rows)


def _dumps(value: Json | bool) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _utc(at: datetime | None) -> str | None:
    return None if at is None else at.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _request(r: StoredRequest) -> Json:
    return {
        "kind": r.kind,
        "subject": r.subject,
        "minutes": r.minutes,
        "reason": r.reason,
        "created_at": _utc(r.created_at),
        "status": r.status,
        "decided_at": _utc(r.decided_at),
        "decision": r.decision_code,
    }


def _command(c: ExportCommand, now: datetime) -> Json:
    """``expired`` once ``not_after`` passed without an answer, as the dashboard shows it (``GetCommandStatus``)."""
    status = "expired" if c.status == "pending" and c.not_after <= now else c.status
    return {"kind": c.kind, "created_at": _utc(c.created_at), "status": status, "result": c.result, "code": c.code}


def _total(t: UsageTotal) -> Json:
    return {"day": t.day.isoformat(), "type": t.type, "subject": t.subject, "seconds": t.total_sec, "count": t.count}


def _event(e: ExportEvent, pc_numbers: dict[uuid.UUID, int]) -> Json:
    """``pc`` is null for a PC that no longer serves the child: it has no number any more."""
    return {
        "ts": _utc(e.ts),
        "type": e.type,
        "subject": e.subject,
        "duration_sec": e.duration_sec,
        "policy_id": str(e.policy_id),
        "pc": pc_numbers.get(e.device_id),
    }


def _audit(a: AuditRow) -> Json:
    return {
        "ts": _utc(a.ts),
        "by": a.actor_role,
        "ip": a.ip,
        "action": a.action,
        "about": a.target.partition(":")[0],  # "child" or "device"
        "old": a.old_value,
        "new": a.new_value,
    }
