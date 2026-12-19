"""Application ports: the acting ``Actor``, plain records, repository Protocols, the Unit of Work.

Use cases depend only on this module (02 §3 dependency rule: ``application`` never imports
SQLAlchemy, FastAPI or ``ogk_server.infra``; enforced by import-linter). The SQLAlchemy
adapters live in ``infra/``. Usage, as in 05 §3.2::

    async with uow as u:
        child = await u.children.get_owned(child_id, actor)  # anti-IDOR (04 §5.5)
        ...
        await u.commit()  # leaving the block without commit rolls everything back

Owner: SV-Server · Task: T-011, T-012, T-020, T-040
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime
from types import TracebackType
from typing import Any, Literal, Protocol, Self

ActorRole = Literal["parent", "admin", "child-view", "system"]


class NotFound(Exception):
    """The row does not exist *or* this actor may not see it. Both are a 404 (04 §5.5)."""


class VersionTaken(Exception):
    """``PolicyRepo.add``: another writer already stored this ``(child, version)`` (a lost race, T-020)."""


@dataclass(frozen=True)
class Actor:
    """Who performs an action, decided once by authentication and never widened afterwards.

    ``parent``: a dashboard account (``id``) that may carry the ``display`` name the child sees as
    "rule set by" (NT4; T-050 fills it from the decrypted account name). ``admin``: kept only until
    T-050 removes it (spec T-085 §3.10 item 2: no admin account); it never has a display name.
    ``child-view``: read-only view of one child, derived from a device access token (``child_id``).
    ``system``: an automatic job (no id).
    """

    role: ActorRole
    id: uuid.UUID | None = None
    child_id: uuid.UUID | None = None
    display: str | None = None

    def __post_init__(self) -> None:
        has_account = self.role in ("parent", "admin")
        if has_account != (self.id is not None) or (self.role == "child-view") != (self.child_id is not None):
            raise ValueError(f"incoherent actor for role {self.role!r}")
        if self.display is not None and self.role != "parent":
            raise ValueError(f"incoherent actor for role {self.role!r}: only a parent has a display name")

    @classmethod
    def parent(cls, account_id: uuid.UUID, display: str | None = None) -> Actor:
        return cls(role="parent", id=account_id, display=display)

    @classmethod
    def admin(cls, account_id: uuid.UUID) -> Actor:
        return cls(role="admin", id=account_id)

    @classmethod
    def child_view(cls, child_id: uuid.UUID) -> Actor:
        return cls(role="child-view", child_id=child_id)

    @classmethod
    def system(cls) -> Actor:
        return cls(role="system")


@dataclass(frozen=True)
class ChildRecord:
    id: uuid.UUID
    parent_id: uuid.UUID


@dataclass(frozen=True)
class DeviceRecord:
    id: uuid.UUID
    child_id: uuid.UUID
    status: str


@dataclass(frozen=True)
class DeviceHealth:
    """What the last heartbeat said about the device; stored overwritten, never as history (PRIVACY.md).

    Owner: SV-Server · Task: T-012
    """

    policy_version: int
    agent_version: str
    flags: frozenset[str]


@dataclass(frozen=True)
class PolicyRecord:
    """A signed policy as stored: ``signature`` is Ed25519 over JCS(``body``) with the key ``kid``.

    Owner: SV-Server · Task: T-012
    """

    version: int
    body: dict[str, Any]
    signature: bytes
    kid: str


@dataclass(frozen=True)
class NewPolicy:
    """A signed policy ready to store. ``body`` already holds the same ``id``, ``version`` and times.

    Owner: SV-Server · Task: T-020
    """

    id: uuid.UUID  # equals body["policy_id"]
    version: int
    body: dict[str, Any]
    signature: bytes  # 64 bytes, Ed25519 over JCS(body)
    kid: str
    issued_at: datetime  # whole seconds, equal to body["issued_at"]
    expires_at: datetime
    created_by: uuid.UUID  # the parent who published it


@dataclass(frozen=True)
class EnrollCodeRecord:
    code_hash: str  # SHA-256 hex of the canonical 8-character code; the code itself is never stored
    child_id: uuid.UUID
    parent_id: uuid.UUID  # the parent who issued it: whose consent pairing records (Decree 13/2023)
    expires_at: datetime
    used_at: datetime | None


@dataclass(frozen=True)
class RefreshTokenRecord:
    token_hash: str  # SHA-256 hex; the token itself is never stored
    device_id: uuid.UUID
    family_id: uuid.UUID  # every token rotated from one pairing shares it
    expires_at: datetime
    used: bool


class ChildRepo(Protocol):
    async def get_owned(self, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
        """The child if ``actor`` may see it; ``NotFound`` otherwise. There is no ``get`` without an actor."""
        ...


class ProfileBindings(Protocol):
    """Which children a device serves (spec T-084 §3.1: the table ``device_profile``).

    ``async`` because the real answer is a database read. Until T-094 adds that table the only
    implementation is ``application.profiles.SingleChildBindings``, a shim over ``device.child_id``.
    """

    async def bound_children(self, device: DeviceRecord) -> tuple[uuid.UUID, ...]:
        """The children bound to the (active, authenticated) ``device``, in a stable order; empty = idle."""
        ...


class DeviceRepo(Protocol):
    async def get_active(self, device_id: uuid.UUID) -> DeviceRecord | None:
        """Authenticate a device id taken from a *verified* token: the device if it is ``active``.

        The one lookup without an actor, because it is how the actor is established (like a login).
        """
        ...

    async def add(self, child_id: uuid.UUID, fingerprint_hash: str, agent_pubkey: bytes) -> DeviceRecord:
        """A new ``active`` device of ``child_id`` (pairing)."""
        ...

    async def revoke_active_by_fingerprint(self, fingerprint_hash: str) -> uuid.UUID | None:
        """Reinstall on the same machine: revoke its active device, if any, and return its id.

        System action during pairing; the fingerprint is ``SHA256(MachineGuid || install_salt)``
        (02 §7.1), which only that machine can produce.
        """
        ...

    async def revoke(self, device_id: uuid.UUID, actor: Actor) -> bool:
        """Set an active device to ``revoked``; True only if this call changed it (so audit once).

        ``system``/``admin``: any device; ``parent``: only devices of their children (else False,
        nothing changes); other roles: ``NotFound``.
        """
        ...

    async def record_heartbeat(
        self, device_id: uuid.UUID, seen_at: datetime, health: DeviceHealth
    ) -> DeviceHealth | None:
        """Set ``last_seen`` and overwrite the health snapshot; return the *previous* one.

        ``None`` means this is the device's first heartbeat. The device id comes from a verified
        token; if the device is no longer ``active`` (revoked meanwhile), ``NotFound`` and nothing
        is written.
        """
        ...


class EnrollCodeRepo(Protocol):
    """Rows are found only by ``SHA256(code)``: knowing the code is the authorization."""

    async def add(self, code_hash: str, child_id: uuid.UUID, created_at: datetime, expires_at: datetime) -> None: ...

    async def get(self, code_hash: str) -> EnrollCodeRecord | None: ...

    async def mark_used(self, code_hash: str, used_at: datetime) -> bool:
        """Atomic ``UPDATE … WHERE used_at IS NULL``: True for exactly one caller (single use)."""
        ...


class RefreshTokenRepo(Protocol):
    """Rows are found only by ``SHA256(token)``: the hash is the credential, so no actor is needed."""

    async def add(self, token_hash: str, device_id: uuid.UUID, family_id: uuid.UUID, expires_at: datetime) -> None: ...

    async def get(self, token_hash: str) -> RefreshTokenRecord | None: ...

    async def mark_used(self, token_hash: str) -> bool:
        """Atomic ``UPDATE … WHERE used = false``: True for exactly one caller (single use)."""
        ...

    async def revoke_family(self, family_id: uuid.UUID) -> None:
        """Make every token of the family unusable (reuse detected, 04 §5.3)."""
        ...

    async def purge_expired(self, now: datetime, limit: int) -> int:
        """Delete at most ``limit`` tokens with ``expires_at <= now`` (PRIVACY.md: 30 days); return how many."""
        ...


@dataclass(frozen=True)
class RenewablePolicy:
    """The latest policy of a child whose ``expires_at`` is near, with what a renewal copies from it.

    Owner: SV-Server · Task: T-020
    """

    child: ChildRecord
    version: int
    body: dict[str, Any]
    created_by: uuid.UUID  # the parent who published the rules; a renewal keeps it (the rules are still theirs)


class PolicyRepo(Protocol):
    """Signed policies of a child, scoped by actor in the query (04 §5.5); ``add`` is T-020.

    ``parent``: own children; ``child-view``: its own child; other roles (``admin``, ``system``):
    ``NotFound``: the operator reads no policy through the application (T-085 §3.10).
    A child the actor may not see looks exactly like a child without a policy.
    """

    async def latest_version(self, child_id: uuid.UUID, actor: Actor) -> int:
        """The highest ``version``, or 0 when there is none (heartbeat ``latest_policy_version``)."""
        ...

    async def latest(self, child_id: uuid.UUID, actor: Actor) -> PolicyRecord | None:
        """The policy with the highest ``version``, or ``None`` (``GET /policy`` → 404)."""
        ...

    async def add(self, child: ChildRecord, policy: NewPolicy) -> None:
        """Store a new version. Takes a ``ChildRecord``, which only ``children.get_owned`` makes.

        So a caller cannot insert a policy for a child it has not checked (anti-IDOR by type, T-020).
        ``UNIQUE(child_id, version)`` is the last line of defence against two writers: a taken version
        raises ``VersionTaken``, and the transaction stays usable (the insert runs in a savepoint).
        """
        ...

    async def expiring(self, before: datetime, actor: Actor, limit: int) -> list[RenewablePolicy]:
        """Children whose **latest** policy expires before ``before``, soonest first, at most ``limit``.

        Only for the ``system`` actor (the renewal job); any other role gets ``NotFound``, so no
        request path can list other families' children.
        """
        ...


@dataclass(frozen=True)
class EventRow:
    """One usage event ready to store: the 7 fields of F3 + ``eid`` (PRIVACY.md §1).

    ``device_id`` is the authenticated device's, never the body's (T-040 Q2).

    Owner: SV-Server · Task: T-040
    """

    eid: uuid.UUID
    ts: datetime  # timezone-aware
    device_id: uuid.UUID
    child_id: uuid.UUID
    type: str
    subject: str  # app name or eTLD+1 (NT2)
    duration_sec: int
    policy_id: uuid.UUID


class EventRepo(Protocol):
    """Usage events (``usage_event``), written only for the child of a ``child-view`` actor (04 §5.5)."""

    async def add_new(self, rows: Sequence[EventRow], actor: Actor) -> set[uuid.UUID]:
        """Insert the rows whose ``eid`` is new; return those ``eid``s (the rest already existed).

        Only a ``child-view`` actor, and every row must belong to ``actor.child_id``: otherwise
        ``NotFound`` and nothing is written (anti-IDOR). Atomic per row, so two concurrent calls
        never both report the same ``eid`` as new.
        """
        ...


class EventQuota(Protocol):
    """Accepted usage events per device per server day (``infra.event_quota.DailyEventQuota``, T-040)."""

    def exhausted(self, device_id: uuid.UUID, day: date) -> bool: ...

    def add(self, device_id: uuid.UUID, day: date, accepted: int) -> None: ...


class AuditRepo(Protocol):
    async def append(
        self,
        actor: Actor,
        ip: str | None,
        action: str,
        target: str,
        old: dict[str, Any] | None = None,
        new: dict[str, Any] | None = None,
    ) -> None:
        """Append one hash-chained row (05 §3.4); only ``parent``/``admin``/``system`` actors. No floats."""
        ...

    async def exists_since(self, action: str, target: str, since: datetime) -> bool:
        """True if a row with this ``action`` and ``target`` was written at ``since`` or later (T-012)."""
        ...


class PolicySigner(Protocol):
    """Signs a policy body with the server's *policy* key; the use case never sees the private key."""

    kid: str

    def sign(self, body: dict[str, Any]) -> bytes:
        """64-byte Ed25519 signature over JCS(``body``)."""
        ...


class PolicyNudger(Protocol):
    """Tells a child's connected PCs that a new policy exists (WebSocket ``refresh_policy``, T-044).

    Best effort: called after the commit, and a failure is logged, never raised to the parent. The
    heartbeat delivers the policy within 60 s anyway (F4.2). The caller gives up after about one
    second, so an adapter should only queue the frames, never wait on a slow connection; and it
    should merge several nudges for one child (``GET /policy`` allows a burst of 3 per device).
    """

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None: ...


class TokenIssuer(Protocol):
    """Token cryptography (``auth.device_tokens.DeviceTokenService``); never touches the database."""

    access_ttl_sec: int
    refresh_ttl_sec: int

    def issue_access(self, device_id: uuid.UUID) -> str: ...

    def new_refresh(self) -> tuple[str, str]:
        """``(token, sha256_hex)``: give the token to the agent, store only the hash."""
        ...

    def hash_refresh(self, token: str) -> str: ...


class UnitOfWork(Protocol):
    """One business operation = one transaction (02 §4.5). Not re-entrant; one per request."""

    children: ChildRepo
    devices: DeviceRepo
    enroll_codes: EnrollCodeRepo
    refresh_tokens: RefreshTokenRepo
    policies: PolicyRepo
    events: EventRepo
    audit: AuditRepo

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None: ...

    async def commit(self) -> None: ...
