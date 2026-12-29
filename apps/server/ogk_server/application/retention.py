"""``ApplyRetention``: one round of the hourly retention job (F3.4, spec T-046 §3.4).

``PRIVACY.md`` promises how long each kind of row is kept; this round applies those promises in small
batches. Each step deletes at most ``RETENTION_BATCH`` rows per transaction and pauses ``PAUSE_SEC``
between batches, so heartbeats and uploads can take SQLite's write lock in between (as in T-041). A
step runs at most ``MAX_BATCHES`` batches per round; a step that still had a full batch makes the
worker run the next round at once. ``now`` is the server's wall clock, read once per round (never the
client's time). The order matters: the audit step runs last, so rows written by the round itself are
never candidates. A round that deleted something logs one line of counts; a quiet round logs nothing.

Owner: SV-Server · Task: T-046, T-124, T-125
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.account_erasure import erase_step
from ogk_server.application.ports import RETENTION_PRUNED, RETENTION_TARGET, Actor, UnitOfWork

log = structlog.get_logger(__name__)

RETENTION_BATCH = 5_000
MAX_BATCHES = 20  # per step per round: 100 000 rows, then the worker runs the next round at once
PAUSE_SEC = 0.02
HISTORY_KEEP = timedelta(days=90)  # events, daily totals, child requests, replaced policies (PRIVACY §1-3)
COMMAND_KEEP = timedelta(days=30)  # PRIVACY §2, T-044 §3.4
CODE_GRACE = timedelta(hours=24)  # an expired pairing code is kept one more day (D5)
ACCOUNT_BATCH = 1  # accounts per transaction: each one cascades through its family's rows (review L2)
ACCOUNT_DELETED = "account.deleted"
AUDIT_KEEP = timedelta(days=365)  # PRIVACY §4; the database trigger refuses rows younger than 364 days (D3)

Step = Callable[[UnitOfWork, datetime, int], Awaitable[int]]


def _system() -> Actor:
    return Actor.system()


async def _history(u: UnitOfWork, now: datetime, n: int) -> int:
    """Finish a "Delete all my child's data" whose request stopped before its last batch (net review I1)."""
    return await u.history.delete_cleared_events(n, _system())


async def _events(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_events_before(now - HISTORY_KEEP, n, _system())


async def _rollups(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_rollups_before((now - HISTORY_KEEP).date(), n, _system())


async def _requests(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_requests_before(now - HISTORY_KEEP, n, _system())


async def _policies(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_replaced_policies(now - HISTORY_KEEP, n, _system())


async def _commands(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_commands_before(now - COMMAND_KEEP, n, _system())


async def _removals(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_done_removals(n, _system())


async def _sessions(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_expired_sessions(now, n, _system())


async def _refresh_tokens(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.refresh_tokens.purge_expired(now, n)


async def _enroll_codes(u: UnitOfWork, now: datetime, n: int) -> int:
    return await u.retention.delete_expired_codes(now - CODE_GRACE, n, _system())


async def _erase_accounts(u: UnitOfWork, now: datetime, n: int) -> int:
    """Finish the erasure of a closed account whose request or CLI run stopped midway (T-125).

    Returns 1 per transaction used, 0 when no account is left to erase; each deletes at most
    ``RETENTION_BATCH`` events.
    """
    parent_id = await u.parents.next_to_erase(_system())
    if parent_id is None:
        return 0
    await erase_step(u, parent_id, now, RETENTION_BATCH)
    return 1


async def _accounts(u: UnitOfWork, now: datetime, n: int) -> int:
    """Phase 2 of account deletion (T-085 §3.10): erased accounts whose PCs are all revoked.

    ``delete_marked`` checks the mark and the devices again in its own statement. One ``account.deleted``
    row per account, target ``parent:<id>``, no email and no name; audit rows about the family stay.
    """
    deleted = 0
    for parent_id in await u.parents.marked_without_active_device(n, _system()):
        if await u.parents.delete_marked(parent_id, _system()):
            await u.audit.append(_system(), None, ACCOUNT_DELETED, f"parent:{parent_id}")
            deleted += 1
    return deleted


async def _audit(u: UnitOfWork, now: datetime, n: int) -> int:
    """Oldest rows first, then one chained anchor in the same transaction (D3): the chain stays verifiable."""
    pruned = await u.audit.prune_before(now - AUDIT_KEEP, n)
    if pruned.rows and pruned.last_seq is not None and pruned.last_hash is not None:
        anchor = {"through_seq": pruned.last_seq, "through_hash": pruned.last_hash.hex(), "rows": pruned.rows}
        await u.audit.append(_system(), None, RETENTION_PRUNED, RETENTION_TARGET, new=anchor)
    return pruned.rows


# A smaller batch for a step whose one row cascades through many (MAX_BATCHES still bounds a round).
STEP_BATCH: Mapping[str, int] = {"erase_accounts": ACCOUNT_BATCH, "accounts": ACCOUNT_BATCH}

STEPS: tuple[tuple[str, Step], ...] = (
    ("history", _history),  # first: an interrupted clear blocks that child's uploads until it is done
    ("events", _events),
    ("rollups", _rollups),
    ("requests", _requests),
    ("policies", _policies),
    ("commands", _commands),
    ("removals", _removals),
    ("sessions", _sessions),
    ("refresh_tokens", _refresh_tokens),
    ("enroll_codes", _enroll_codes),
    ("erase_accounts", _erase_accounts),  # before "accounts": only an erased account is deleted
    ("accounts", _accounts),
    ("audit", _audit),  # last: never prunes what this round wrote
)


@dataclass(frozen=True)
class RetentionReport:
    counts: Mapping[str, int]  # rows deleted per step, by step name
    more: bool  # a step stopped on a full batch: run the next round at once


class ApplyRetention:
    def __init__(
        self,
        uow: UnitOfWork,
        clock: Clock,
        steps: tuple[tuple[str, Step], ...] = STEPS,
        batch: int = RETENTION_BATCH,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._steps = steps
        self._batch = batch

    async def __call__(self) -> RetentionReport:
        now = self._clock.wall()
        counts: dict[str, int] = {}
        more = False
        for name, step in self._steps:
            try:
                counts[name], full = await self._run(step, now, min(self._batch, STEP_BATCH.get(name, self._batch)))
            except Exception as exc:  # not CancelledError; one failing step (a refused audit delete) stops no other
                log.error("retention_step_failed", code=name, error_class=type(exc).__name__)
                counts[name], full = 0, False
            more = more or full
        if any(counts.values()):  # a quiet round logs nothing, like the idle sweep
            _log(counts)
        return RetentionReport(counts, more)

    async def _run(self, step: Step, now: datetime, batch: int) -> tuple[int, bool]:
        """Batches of one step, one transaction each; ``(rows deleted, last batch was full)``."""
        total = 0
        for _ in range(MAX_BATCHES):
            async with self._uow as u:
                deleted = await step(u, now, batch)
                await u.commit()
            total += deleted
            if deleted < batch:
                return total, False
            await asyncio.sleep(PAUSE_SEC)
        return total, True


def _log(counts: Mapping[str, int]) -> None:
    """Explicit keys only: logging_setup's allowlist test scans every keyword of every log call."""
    log.info(
        "retention_round",
        history=counts.get("history", 0),
        events=counts.get("events", 0),
        rollups=counts.get("rollups", 0),
        requests=counts.get("requests", 0),
        policies=counts.get("policies", 0),
        commands=counts.get("commands", 0),
        removals=counts.get("removals", 0),
        sessions=counts.get("sessions", 0),
        refresh_tokens=counts.get("refresh_tokens", 0),
        enroll_codes=counts.get("enroll_codes", 0),
        erase_accounts=counts.get("erase_accounts", 0),
        accounts=counts.get("accounts", 0),
        audit=counts.get("audit", 0),
    )
