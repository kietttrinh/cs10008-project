"""SQLAlchemy Unit of Work (02 §4.5, 05 §3.2) and its FastAPI dependency ``get_uow``.

Each ``async with uow:`` opens one session = one transaction and builds the repositories on it.
``commit()`` makes the writes durable; leaving the block without it (or on an exception) rolls
everything back, so e.g. device + tokens + audit are written together or not at all. After the
block the repositories are removed, so they cannot be used outside a transaction by mistake.

T-012: a commit that revoked devices evicts them from the ``DeviceStatusCache`` right after it
succeeds, so no use case can forget to, and a rolled-back revoke evicts nothing.

Owner: SV-Server · Task: T-011, T-012, T-040, T-044, T-046, T-050, T-094, T-085, T-125
"""

from __future__ import annotations

from types import TracebackType
from typing import Self, cast

from fastapi import Request
from ogk_core.domain.clock import Clock
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ogk_server.application.ports import (
    AuditRepo,
    ChildRepo,
    CommandRepo,
    DeviceRepo,
    EnrollCodeRepo,
    EventRepo,
    ExportRepo,
    HistoryRepo,
    ParentRepo,
    PasswordResetRepo,
    PolicyRepo,
    ProfileRepo,
    PurgeRepo,
    RecoveryCodeRepo,
    RefreshTokenRepo,
    RemovalRepo,
    ReportRepo,
    RequestRepo,
    RetentionRepo,
    RollupRepo,
    SessionRepo,
    SignupRequestRepo,
)
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.infra.account_repos import (
    SqlParentRepo,
    SqlPasswordResetRepo,
    SqlRecoveryCodeRepo,
    SqlSessionRepo,
    SqlSignupRequestRepo,
)
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.export_repos import SqlExportRepo
from ogk_server.infra.purge_repos import SqlPurgeRepo
from ogk_server.infra.repositories import (
    SqlChildRepo,
    SqlCommandRepo,
    SqlDeviceRepo,
    SqlEnrollCodeRepo,
    SqlEventRepo,
    SqlPolicyRepo,
    SqlProfileRepo,
    SqlRefreshTokenRepo,
    SqlRemovalRepo,
    SqlReportRepo,
    SqlRequestRepo,
    SqlRollupRepo,
)
from ogk_server.infra.retention_repos import SqlHistoryRepo, SqlRetentionRepo
from ogk_server.infra.ws_hub import CLOSE_REVOKED, InMemoryCommandHub

_REPOS = (
    "children",
    "parents",
    "sessions",
    "recovery_codes",
    "signup_requests",
    "password_resets",
    "devices",
    "profiles",
    "removals",
    "purges",
    "history",
    "retention",
    "enroll_codes",
    "refresh_tokens",
    "policies",
    "commands",
    "requests",
    "events",
    "rollups",
    "reports",
    "exports",
    "audit",
)


class SqlUnitOfWork:
    """Implements ``application.ports.UnitOfWork``. One instance per request; not re-entrant."""

    children: ChildRepo
    parents: ParentRepo
    sessions: SessionRepo
    recovery_codes: RecoveryCodeRepo
    signup_requests: SignupRequestRepo
    password_resets: PasswordResetRepo
    devices: DeviceRepo
    profiles: ProfileRepo
    removals: RemovalRepo
    purges: PurgeRepo
    history: HistoryRepo
    retention: RetentionRepo
    enroll_codes: EnrollCodeRepo
    refresh_tokens: RefreshTokenRepo
    policies: PolicyRepo
    commands: CommandRepo
    requests: RequestRepo
    events: EventRepo
    rollups: RollupRepo
    reports: ReportRepo
    exports: ExportRepo
    audit: AuditRepo

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        clock: Clock,
        *,
        read_only: bool = False,
        device_cache: DeviceStatusCache | None = None,
        command_hub: InMemoryCommandHub | None = None,
    ) -> None:
        """``read_only=True`` with ``Database.read_sessions``: never takes the write lock, cannot commit.

        ``device_cache``: where committed revokes are evicted; None when nothing caches devices.
        ``command_hub``: its sockets of a revoked device are closed with ``4403`` right after the commit.
        """
        self._sessions = sessions
        self._clock = clock
        self.read_only = read_only
        self._device_cache = device_cache
        self._command_hub = command_hub
        self._session: AsyncSession | None = None

    async def __aenter__(self) -> Self:
        if self._session is not None:
            raise RuntimeError("unit of work already in use (not re-entrant)")
        self._session = self._sessions()
        self.children = SqlChildRepo(self._session)
        self.parents = SqlParentRepo(self._session)
        self.sessions = SqlSessionRepo(self._session)
        self.recovery_codes = SqlRecoveryCodeRepo(self._session)
        self.signup_requests = SqlSignupRequestRepo(self._session)
        self.password_resets = SqlPasswordResetRepo(self._session)
        self.devices = SqlDeviceRepo(self._session)
        self.profiles = SqlProfileRepo(self._session)
        self.removals = SqlRemovalRepo(self._session)
        self.purges = SqlPurgeRepo(self._session)
        self.history = SqlHistoryRepo(self._session)
        self.retention = SqlRetentionRepo(self._session)
        self.enroll_codes = SqlEnrollCodeRepo(self._session)
        self.refresh_tokens = SqlRefreshTokenRepo(self._session)
        self.policies = SqlPolicyRepo(self._session)
        self.commands = SqlCommandRepo(self._session)
        self.requests = SqlRequestRepo(self._session)
        self.events = SqlEventRepo(self._session)
        self.rollups = SqlRollupRepo(self._session)
        self.reports = SqlReportRepo(self._session)
        self.exports = SqlExportRepo(self._session)
        self.audit = SqlAuditRepo(self._session, self._clock)
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        session, self._session = self._session, None
        for name in _REPOS:
            self.__dict__.pop(name, None)
        if session is not None:
            try:
                await session.rollback()  # no-op after commit(); discards anything uncommitted
            finally:
                await session.close()

    async def begin(self) -> None:
        """``BEGIN IMMEDIATE`` now (the ``begin`` event of ``infra.db``) instead of at the first statement."""
        if self._session is None:
            raise RuntimeError("begin() outside 'async with uow'")
        await self._session.connection()

    async def commit(self) -> None:
        if self._session is None:
            raise RuntimeError("commit() outside 'async with uow'")
        if self.read_only:
            raise RuntimeError("commit() on a read-only unit of work")
        await self._session.commit()
        revoked = cast(SqlDeviceRepo, self.devices).revoked  # what this adapter adds to the port
        if self._device_cache is not None and revoked:
            self._device_cache.evict(revoked)
        if self._command_hub is not None and revoked:
            self._command_hub.close_many(revoked, CLOSE_REVOKED)  # queues the close, never waits
        revoked.clear()  # a later commit in the same block evicts only its own revokes


def get_uow(request: Request) -> SqlUnitOfWork:
    """FastAPI dependency: a fresh unit of work on the application's database and clock."""
    state = request.app.state
    return SqlUnitOfWork(
        state.db.sessions,
        state.clock,
        device_cache=getattr(state, "device_cache", None),
        command_hub=getattr(state, "command_hub", None),
    )


def get_read_uow(request: Request) -> SqlUnitOfWork:
    """FastAPI dependency for lookups only: runs beside the writer instead of queuing for its lock."""
    return SqlUnitOfWork(request.app.state.db.read_sessions, request.app.state.clock, read_only=True)
