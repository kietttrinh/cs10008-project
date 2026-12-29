"""Application ports: the acting ``Actor``, plain records, repository Protocols, the Unit of Work.

Use cases depend only on this module (02 §3 dependency rule: ``application`` never imports
SQLAlchemy, FastAPI or ``ogk_server.infra``; enforced by import-linter). The SQLAlchemy
adapters live in ``infra/``. Usage, as in 05 §3.2::

    async with uow as u:
        child = await u.children.get_owned(child_id, actor)  # anti-IDOR (04 §5.5)
        ...
        await u.commit()  # leaving the block without commit rolls everything back

Owner: SV-Server · Task: T-011, T-012, T-020, T-040, T-041, T-044, T-046, T-047, T-050, T-051, T-085,
T-099, T-125
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from enum import StrEnum
from types import TracebackType
from typing import Any, Literal, Protocol, Self, get_args

from ogk_core.protocol.messages import SignedEnvelope

# No admin role (spec T-085 §3.10 item 2, T-050): the operator uses the server CLI as ``system``.
ActorRole = Literal["parent", "child-view", "system"]


class NotFound(Exception):
    """The row does not exist *or* this actor may not see it. Both are a 404 (04 §5.5)."""


class RequestPending(Exception):
    """``RequestRepo.add``: the child already has a pending ``more_time`` (one per child, spec T-048 D4)."""


class VersionTaken(Exception):
    """``PolicyRepo.add``: another writer already stored this ``(child, version)`` (a lost race, T-020)."""


@dataclass(frozen=True)
class Actor:
    """Who performs an action, decided once by authentication and never widened afterwards.

    ``parent``: a dashboard account (``id``) that may carry the ``display`` name the child sees as
    "rule set by" (NT4; T-050 fills it from the decrypted account name). ``child-view``: read-only
    view of one child, derived from a device access token (``child_id``). ``system``: an automatic
    job or the operator CLI (no id). Any other role, ``"admin"`` included, cannot be built (06 S15).
    """

    role: ActorRole
    id: uuid.UUID | None = None
    child_id: uuid.UUID | None = None
    display: str | None = None

    def __post_init__(self) -> None:
        if self.role not in get_args(ActorRole):
            raise ValueError(f"unknown actor role {self.role!r}")
        has_account = self.role == "parent"
        if has_account != (self.id is not None) or (self.role == "child-view") != (self.child_id is not None):
            raise ValueError(f"incoherent actor for role {self.role!r}")
        if self.display is not None and self.role != "parent":
            raise ValueError(f"incoherent actor for role {self.role!r}: only a parent has a display name")

    @classmethod
    def parent(cls, account_id: uuid.UUID, display: str | None = None) -> Actor:
        return cls(role="parent", id=account_id, display=display)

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
class ChildNames:
    """The encrypted display names an audit page shows: the child's and its owner's (T-047 D5).

    ``*_enc`` go through ``FieldCipher`` with ``EncryptedColumn.CHILD_DISPLAY_NAME`` /
    ``PARENT_ACCOUNT_NAME`` and the row id (``child_id`` / ``parent_id``).
    """

    child_id: uuid.UUID
    child_name_enc: str
    parent_id: uuid.UUID
    parent_name_enc: str


@dataclass(frozen=True)
class DeviceRecord:
    """An authenticated device. Its children are in ``device_profile`` (``ProfileBindings``), not here.

    Owner: SV-Server · Task: T-011, T-094
    """

    id: uuid.UUID
    parent_id: uuid.UUID
    status: str


@dataclass(frozen=True)
class DeviceHealth:
    """What the last heartbeat said about the device; stored overwritten, never as history (PRIVACY.md).

    The policy version is per child and stored on ``device_profile`` (``ProfileRepo.record_versions``).
    ``last_seen`` is set only on the previous snapshot ``record_heartbeat`` returns: when that heartbeat came.

    Owner: SV-Server · Task: T-012, T-094
    """

    agent_version: str
    flags: frozenset[str]
    last_seen: datetime | None = None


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
class CommandRecord:
    """An urgent command as stored. ``actor_display_enc`` is the sender's name, still encrypted.

    Owner: SV-Server · Task: T-044
    """

    id: uuid.UUID
    device_id: uuid.UUID
    child_id: uuid.UUID
    kind: str
    args: dict[str, Any]
    created_by: uuid.UUID | None  # NULL: a system command, or a sender whose account was deleted
    actor_display_enc: str | None
    created_at: datetime
    not_after: datetime
    status: str  # "pending" | "acked" | "expired" (stored by an unbinding, else computed: GetCommandStatus)
    result: str | None  # "done" | "rejected", set with the ack
    code: str | None
    acked_at: datetime | None


@dataclass(frozen=True)
class NewCommand:
    """A command ready to store (``pending``). ``not_after`` is whole seconds, like ``created_at``.

    Owner: SV-Server · Task: T-044
    """

    id: uuid.UUID
    child_id: uuid.UUID
    kind: str
    args: dict[str, Any]
    created_by: uuid.UUID | None  # None: a system command (the expiry of a child request, T-048)
    actor_display_enc: str | None
    created_at: datetime
    not_after: datetime


@dataclass(frozen=True)
class NewRequest:
    """A child request as the agent sent it (``POST /requests``); ``device_id`` comes from the token.

    Owner: SV-Server · Task: T-048
    """

    eid: uuid.UUID
    child_id: uuid.UUID
    kind: str  # more_time | wrong_block
    subject: str | None  # host or exe name, only for wrong_block
    minutes: int | None  # only for more_time
    reason: str | None  # only for more_time
    created_at: datetime


@dataclass(frozen=True)
class StoredRequest:
    """A ``child_request`` row as the T-048 use cases need it. ``subject`` is never logged (NT2).

    Owner: SV-Server · Task: T-048
    """

    eid: uuid.UUID
    child_id: uuid.UUID
    device_id: uuid.UUID
    kind: str
    subject: str | None
    minutes: int | None
    reason: str | None
    status: str  # pending | approved | rejected
    created_at: datetime
    decided_at: datetime | None
    decision_code: str | None  # by_parent | expired; None while pending
    cmd_id: uuid.UUID | None  # the command that carries the decision
    notice_cmd_id: uuid.UUID | None  # the `not_delivered` follow-up, at most one


@dataclass(frozen=True)
class DeviceSummary:
    """What the operator may see of a device: no host name, no child, no parent (spec T-085 §3.10)."""

    id: uuid.UUID
    status: str
    last_seen: datetime | None


@dataclass(frozen=True)
class EnrollCodeRecord:
    code_hash: str  # SHA-256 hex of the canonical 8-character code; the code itself is never stored
    child_id: uuid.UUID
    parent_id: uuid.UUID  # the parent who issued it: whose consent pairing records (Law 91/2025/QH15)
    expires_at: datetime
    used_at: datetime | None


@dataclass(frozen=True)
class ParentRecord:
    """A dashboard account as login and the session dependency need it. ``*_enc`` go through ``FieldCipher``."""

    id: uuid.UUID
    role: str  # "parent"; any other stored value (the schema still allows "admin") cannot log in
    locale: str
    account_name_enc: str
    pw_hash: str = field(repr=False)
    totp_enabled: bool  # a secret is stored: login needs the second step (T-099)
    failed_logins: int
    locked_until: datetime | None
    deletion_requested_at: datetime | None = None  # phase 1 of account deletion (T-046): no login any more
    totp_secret_enc: str | None = field(default=None, repr=False)
    totp_enabled_at: datetime | None = None
    totp_last_step: int | None = None  # the last time step used: a code is never accepted twice
    totp_locked_until: datetime | None = None  # the second factor's own lock, apart from ``locked_until``


@dataclass(frozen=True)
class NewParent:
    """A parent row created by the signup confirm (T-085). ``*_enc`` already encrypted for ``id``."""

    id: uuid.UUID
    email_enc: str = field(repr=False)
    email_hash: str
    account_name_enc: str = field(repr=False)
    pw_hash: str = field(repr=False)
    locale: str


class EmailTaken(Exception):
    """``ParentRepo.add``: an account with this ``email_hash`` already exists (the UNIQUE guard)."""


@dataclass(frozen=True)
class SignupLinkRecord:
    """A live signup link found by its token hash (T-085 §3.18)."""

    id: uuid.UUID  # the AAD row id of email_enc
    email_hash: str
    email_enc: str | None = field(repr=False)
    locale: str
    expires_at: datetime


@dataclass(frozen=True)
class ResetLinkRecord:
    """A live password reset link found by its token hash (T-085 §3.13)."""

    parent_id: uuid.UUID
    expires_at: datetime


@dataclass(frozen=True)
class SessionRecord:
    id_hash: str  # SHA-256 of the cookie's session id; the id itself is never stored
    parent_id: uuid.UUID
    expires_at: datetime
    csrf_secret: str = field(repr=False)


@dataclass(frozen=True)
class RefreshTokenRecord:
    token_hash: str  # SHA-256 hex; the token itself is never stored
    device_id: uuid.UUID
    family_id: uuid.UUID  # every token rotated from one pairing shares it
    expires_at: datetime
    used: bool


@dataclass(frozen=True)
class RollupEvent:
    """One ``usage_event`` as the rollup reads it: no ``eid``, device or policy (spec T-041 §3.2)."""

    ts: datetime
    type: str
    subject: str
    duration_sec: int


@dataclass(frozen=True)
class UsageTotal:
    """One ``daily_rollup`` row: what the report adds up and ranks."""

    day: date
    type: str
    subject: str
    total_sec: int
    count: int


@dataclass(frozen=True)
class RequestRecord:
    id: uuid.UUID
    kind: str
    subject: str | None
    minutes: int | None
    reason: str | None
    status: str
    created_at: datetime


@dataclass(frozen=True)
class DeviceRow:
    """An active device for the dashboard. ``hostname_enc`` goes through ``FieldCipher``; NULL until stored."""

    id: uuid.UUID
    hostname_enc: str | None
    last_seen: datetime | None
    policy_version: int | None
    flags: tuple[str, ...]
    pc_number: int = 0  # "An's PC 1" (T-095)


@dataclass(frozen=True)
class ChildProfile:
    display_name_enc: str


@dataclass(frozen=True)
class ChildListRow:
    """One child of the acting parent, for the dashboard header. The name is encrypted.

    Owner: SV-Server · Task: T-104
    """

    id: uuid.UUID
    display_name_enc: str
    age_preset: str
    pending_requests: int = 0  # waiting for the parent's answer (NT3, T-127)


class ChildRepo(Protocol):
    async def get_owned(self, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
        """The child if ``actor`` may see it; ``NotFound`` otherwise. There is no ``get`` without an actor."""
        ...

    async def lock(self, child_id: uuid.UUID, actor: Actor) -> bool:
        """``SELECT … FOR UPDATE`` on the child row (parent: own child; ``system``). False if absent or not owned.

        "Delete all my child's data" and the rollup write take it first, so on PostgreSQL the rollup's
        "was the history deleted?" check sees a deletion that committed meanwhile (T-046).
        """
        ...

    async def names_of(self, child_id: uuid.UUID, actor: Actor) -> ChildNames:
        """The child's and its owner's encrypted names if ``actor`` may see the child; ``NotFound`` otherwise."""
        ...

    async def add(
        self, actor: Actor, child_id: uuid.UUID, display_name_enc: str, birth_year_enc: str, age_preset: str
    ) -> ChildRecord:
        """A new child ``child_id`` of ``actor`` (parent only, else ``NotFound``); ``parent_id`` comes from the actor.

        ``child_id`` is chosen by the use case so the encrypted name and year are bound to it (spec T-051 D1).
        """
        ...

    async def count_of(self, actor: Actor) -> int:
        """How many children ``actor`` has (parent only, else ``NotFound``)."""
        ...

    async def list_of(self, actor: Actor) -> list[ChildListRow]:
        """All children of ``actor`` in no useful order (parent only, else ``NotFound``)."""
        ...

    async def delete(self, child_id: uuid.UUID, actor: Actor) -> bool:
        """Delete the child and, by cascade, every row about it (T-111). False if it is not ``actor``'s.

        Parent only, else ``NotFound``. ``device_removal`` and ``audit_log`` rows stay: they hold no foreign key.
        """
        ...

    async def first_of_marked(self, parent_id: uuid.UUID, actor: Actor) -> uuid.UUID | None:
        """A child of an account marked for deletion, None when none is left (``system`` only, T-125)."""
        ...

    async def delete_of_marked(self, child_id: uuid.UUID, actor: Actor) -> bool:
        """``delete`` for ``system``: only a child whose account is marked for deletion (T-125)."""
        ...


class ParentRepo(Protocol):
    """Accounts. Login runs before there is an actor, so the login methods take the id it found."""

    async def get_by_email_hash(self, email_hash: str) -> ParentRecord | None:
        """The one lookup without an actor: it is how the actor is established (like ``get_active``)."""
        ...

    async def get(self, actor: Actor) -> ParentRecord:
        """The actor's own account (parent only); ``NotFound`` otherwise."""
        ...

    async def record_failure(
        self, parent_id: uuid.UUID, now: datetime, max_failures: int, lock_for: timedelta
    ) -> datetime | None:
        """One atomic ``UPDATE … RETURNING``: count a wrong password; ``locked_until`` if the account is locked.

        A lock that has expired starts a new count. The ``max_failures``-th failure sets
        ``locked_until = now + lock_for`` and resets the count, so parallel failures cannot pass it.
        While a lock is running the row is left as is (no count, no extension) and its end is returned.
        """
        ...

    async def reset_failures(self, parent_id: uuid.UUID) -> None: ...

    async def set_locale(self, actor: Actor, locale: str) -> None:
        """The dashboard language of the acting parent's own account (parent only, else ``NotFound``)."""
        ...

    async def set_pw_hash(self, parent_id: uuid.UUID, pw_hash: str) -> None:
        """Replace the password hash (rehash at login; T-085 password reset)."""
        ...

    async def unlock(self, parent_id: uuid.UUID, actor: Actor) -> bool:
        """Operator CLI (``system`` only, else ``NotFound``): clear the failed-login lock and nothing else."""
        ...

    async def mark_for_deletion(self, parent_id: uuid.UUID, now: datetime, actor: Actor) -> bool:
        """Phase 1 of account deletion (``system`` only): set ``deletion_requested_at`` if unset. True if set now."""
        ...

    async def count_children(self, parent_id: uuid.UUID, actor: Actor) -> int:
        """How many children the account has (``system`` only): a count for the operator, nothing else."""
        ...

    async def marked_without_active_device(self, limit: int, actor: Actor) -> list[uuid.UUID]:
        """Phase 2 candidates (``system`` only): marked and erased accounts with no active device, oldest first."""
        ...

    async def get_email_hash(self, parent_id: uuid.UUID, actor: Actor) -> str | None:
        """The lookup key of the account's email, to end its live signup link (``system`` only, T-125)."""
        ...

    async def next_to_erase(self, actor: Actor) -> uuid.UUID | None:
        """The oldest account marked for deletion that still holds personal data (``system`` only, T-125)."""
        ...

    async def erase_marked(self, parent_id: uuid.UUID, email_hash: str, actor: Actor) -> bool:
        """Empty every personal column of a marked account without children, and its PCs' host names (T-125).

        ``email_hash`` is a random value: the column is unique and the old email becomes free. False if the
        account is not marked, still has a child or is already erased. ``system`` only.
        """
        ...

    async def delete_marked(self, parent_id: uuid.UUID, actor: Actor) -> bool:
        """Phase 2 (``system`` only): delete the account if it is marked, erased and has no active device.

        The re-check is in the statement itself; ``ON DELETE CASCADE`` takes every row of the family.
        """
        ...

    async def enable_totp(self, parent_id: uuid.UUID, secret_enc: str, step: int, now: datetime) -> bool:
        """Turn TOTP on (T-099) unless it already is; ``step`` is the one that confirmed the secret."""
        ...

    async def disable_totp(self, parent_id: uuid.UUID) -> bool:
        """Clear the secret, dates, counter and lock; False if TOTP was off."""
        ...

    async def record_totp_failure(
        self, parent_id: uuid.UUID, now: datetime, max_failures: int, lock_for: timedelta
    ) -> datetime | None:
        """``record_failure`` for the second factor's own counter and lock."""
        ...

    async def reset_totp_failures(self, parent_id: uuid.UUID) -> None: ...

    async def use_totp_step(self, parent_id: uuid.UUID, step: int) -> bool:
        """Mark the step as used; False if it, or a later one, already was (replay)."""
        ...

    async def add(self, parent: NewParent) -> None:
        """Insert a new account (T-085 signup confirm); ``EmailTaken`` if the ``email_hash`` is used."""
        ...

    async def get_email_enc(self, parent_id: uuid.UUID) -> str | None:
        """The encrypted email of an account found by a reset token (T-085); None if it is gone."""
        ...


class SignupRequestRepo(Protocol):
    """Signup links (T-085 §3.18). Found by ``email_hash`` or by ``SHA256(token)``; no actor (no account yet)."""

    async def has_live(self, email_hash: str, now: datetime) -> bool: ...

    async def count_for_email_since(self, email_hash: str, since: datetime) -> int: ...

    async def count_since(self, since: datetime) -> int: ...

    async def add(
        self,
        row_id: uuid.UUID,
        email_hash: str,
        email_enc: str,
        locale: str,
        token_hash: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> None: ...

    async def find_live(self, token_hash: str, now: datetime) -> SignupLinkRecord | None: ...

    async def claim(self, token_hash: str, now: datetime) -> bool:
        """Atomic ``UPDATE … SET used_at, email_enc = NULL WHERE unused AND not expired``: True for one caller."""
        ...

    async def delete_spent_for_email(self, email_hash: str, now: datetime) -> int:
        """Used and expired rows of one address (operator ``reset-limit``); the live one stays."""
        ...

    async def delete_live_for_email(self, email_hash: str, now: datetime) -> int:
        """The live link of one address (phase 1 of account deletion, T-046 D8); spent rows stay."""
        ...

    async def forget_email(self, email_hash: str) -> int:
        """Blank the address in the rows left (T-125): an expired link keeps it. The rows stay for the mail limits."""
        ...

    async def delete_created_before(self, cutoff: datetime) -> int: ...


class PasswordResetRepo(Protocol):
    """Password reset links (T-085 §3.13). Found by ``parent_id`` or by ``SHA256(token)``."""

    async def has_live(self, parent_id: uuid.UUID, now: datetime) -> bool: ...

    async def count_for_parent_since(self, parent_id: uuid.UUID, since: datetime) -> int: ...

    async def count_since(self, since: datetime) -> int: ...

    async def add(self, parent_id: uuid.UUID, token_hash: str, created_at: datetime, expires_at: datetime) -> None: ...

    async def find_live(self, token_hash: str, now: datetime) -> ResetLinkRecord | None: ...

    async def claim(self, token_hash: str, now: datetime) -> bool:
        """Atomic ``UPDATE … SET used_at WHERE unused AND not expired``: True for exactly one caller."""
        ...

    async def delete_spent_for_parent(self, parent_id: uuid.UUID, now: datetime) -> int: ...

    async def delete_live_for_parent(self, parent_id: uuid.UUID, now: datetime) -> int:
        """The live link of one account (phase 1 of account deletion, T-046 D8); spent rows stay."""
        ...

    async def delete_all_for_parent(self, parent_id: uuid.UUID) -> int:
        """Every link of one account (its erasure, T-125)."""
        ...

    async def delete_created_before(self, cutoff: datetime) -> int: ...


class SessionRepo(Protocol):
    """Parent sessions, found by ``SHA256(session id)``: the hash is the credential."""

    async def add_if_hash_matches(
        self,
        parent_id: uuid.UUID,
        expected_pw_hash: str,
        id_hash: str,
        expires_at: datetime,
        csrf_secret: str,
        *,
        now: datetime,
        mfa_pending: bool = False,
    ) -> bool:
        """Insert the session only if ``parent.pw_hash`` still equals ``expected_pw_hash`` (compare-and-set,
        spec T-085 §3.14) and the account is not locked at ``now``: a password reset or a lock committed
        after the verification blocks the login. A pending step (``mfa_pending``) needs TOTP on and a full
        session needs it off, so a login in flight while TOTP is turned on cannot skip the code (T-099)."""
        ...

    async def get(self, id_hash: str) -> SessionRecord | None:
        """A full session; a pending second step is not one and gives None (T-099)."""
        ...

    async def get_pending(self, id_hash: str, now: datetime) -> SessionRecord | None:
        """A second step still waiting for its code, not expired."""
        ...

    async def promote(
        self, id_hash: str, new_id_hash: str, csrf_secret: str, expires_at: datetime, *, now: datetime
    ) -> bool:
        """Turn a live pending step into a full session under a **new** id; False if it is gone."""
        ...

    async def delete_others_of(self, parent_id: uuid.UUID, keep_id_hash: str) -> int:
        """Every session and pending step of the parent except one."""
        ...

    async def delete(self, id_hash: str) -> None: ...

    async def delete_all_of(self, parent_id: uuid.UUID) -> int:
        """Every session of the parent (T-085 password reset); how many were deleted."""
        ...

    async def delete_expired_of(self, parent_id: uuid.UUID, now: datetime) -> int: ...


class RecoveryCodeRepo(Protocol):
    """Recovery codes of the second factor (T-099), by ``SHA256(code)``. A used code is deleted."""

    async def replace_all(self, parent_id: uuid.UUID, code_hashes: list[str]) -> None:
        """Delete every code of the parent, then add these (an empty list only deletes)."""
        ...

    async def use(self, parent_id: uuid.UUID, code_hash: str) -> bool:
        """Delete the code; True for exactly one caller."""
        ...

    async def count(self, parent_id: uuid.UUID) -> int: ...


class TotpCodes(Protocol):
    """RFC 6238 (``auth.totp.TotpService``)."""

    def new_secret(self) -> str: ...

    def uri(self, secret: str, label: str) -> str: ...

    def matching_step(self, secret: str, code: str, now: datetime) -> int | None:
        """The time step ``code`` belongs to, within one step of ``now``; None if it matches none."""
        ...


class HashingBusy(Exception):
    """503 ``server_busy``: too many Argon2 calls already wait (spec T-085 D6), raised by every
    ``PasswordChecker`` / ``PasswordHasher`` method before it queues (review #145: a hard cap)."""


class PasswordChecker(Protocol):
    """Argon2id verification off the event loop (``auth.passwords.PasswordService``)."""

    async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
        """``(ok, new_hash)``: ``new_hash`` is a rehash with today's parameters, when needed."""
        ...

    async def verify_dummy(self, password: str) -> None:
        """Spend the time of one verification when there is no usable account."""
        ...


class EmailLookup(Protocol):
    """``auth.email_lookup.EmailHasher``: keyed hash of the normalised email (``parent.email_hash``)."""

    def hash(self, email: str) -> str: ...


class PasswordHasher(Protocol):
    """Argon2id hashing off the event loop (``auth.passwords.PasswordService``, spec T-085 §3.3 step 8)."""

    async def hash(self, password: str) -> str: ...


MailPurpose = Literal["signup", "reset", "password_changed", "totp_disabled", "account_deleted"]


@dataclass(frozen=True)
class OutgoingMail:
    """One plain-text mail (spec T-085 §3.16). ``body`` may hold a live link: never logged."""

    to: str = field(repr=False)
    subject: str
    body: str = field(repr=False)
    purpose: MailPurpose


class MailSender(Protocol):
    """``infra.mail.SmtpMailSender`` (tests: ``FakeMailSender``). Never raises.

    ``not_after``: a link mail is not retried once its token has expired (§3.16).
    Returns True when the SMTP server accepted the message.
    """

    async def send(self, mail: OutgoingMail, not_after: datetime | None) -> bool: ...


class SessionIds(Protocol):
    """Session id and CSRF secret generation (``auth.sessions.SessionIdService``)."""

    def new(self) -> tuple[str, str]:
        """``(sid, sha256_hex)``: the cookie gets ``sid``, the database the hash."""
        ...

    def hash(self, sid: str) -> str: ...

    def new_csrf_secret(self) -> str: ...


class EncryptedColumn(StrEnum):
    """Every encrypted column, as the ``table:column`` part of its AAD (04 §4.1). A closed list.

    The value never changes once rows use it.
    """

    PARENT_EMAIL = "parent:email_enc"
    PARENT_ACCOUNT_NAME = "parent:account_name_enc"
    PARENT_TOTP = "parent:totp_secret_enc"  # pragma: allowlist secret (column name, not a secret)
    CHILD_DISPLAY_NAME = "child:display_name_enc"
    CHILD_BIRTH_YEAR = "child:birth_year_enc"
    DEVICE_HOSTNAME = "device:hostname_enc"
    COMMAND_ACTOR_DISPLAY = "command:actor_display_enc"  # T-044: the sender's name the child sees (NT4)
    SIGNUP_REQUEST_EMAIL = "signup_request:email_enc"  # T-085: re-encrypted for the parent row at confirm


class FieldDecryptError(Exception):
    """A stored value that does not decrypt (tampered, moved from another row, wrong key).

    Carries the column only: never the row id, the stored text or the key. The API answers 500 and
    never shows the stored text instead (spec T-051 D6).
    """

    def __init__(self, column: EncryptedColumn) -> None:
        super().__init__(f"cannot decrypt {column.value}")
        self.column = column


class FieldCipher(Protocol):
    """Encryption of the ``*_enc`` columns (04 §4.1): AES-256-GCM bound to ``column`` and ``row_id``.

    A use case that inserts a row generates its id first, so the value is sealed before the insert
    (spec T-051 D1). ``decrypt`` raises ``FieldDecryptError``; it never returns the stored text.
    """

    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str: ...

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str: ...


def parent_display_name(cipher: FieldCipher, parent: ParentRecord) -> str:
    """The name the parent chose (e.g. "Mẹ"), what the child sees as "set by" (NT4)."""
    return cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent.id, parent.account_name_enc)


class ProfileBindings(Protocol):
    """Which children a device serves (spec T-084 §3.1: the table ``device_profile``).

    ``async`` because the answer is a database read (``infra.bindings.SqlProfileBindings``, T-094).
    A revoked device has no binding left: every revoke deletes its rows.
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

    async def get_owned(self, device_id: uuid.UUID, actor: Actor) -> DeviceRecord:
        """An ``active`` device the parent owns (``device.parent_id``); ``NotFound`` for anything else
        (another family's device, a revoked one, any other role). No ``get`` by id without an actor."""
        ...

    async def add(
        self, parent_id: uuid.UUID, child_id: uuid.UUID, fingerprint_hash: str, agent_pubkey: bytes
    ) -> DeviceRecord:
        """Pairing: a new ``active`` device owned by ``parent_id`` and its first binding, ``child_id``."""
        ...

    async def revoke_active_by_fingerprint(self, fingerprint_hash: str) -> uuid.UUID | None:
        """Reinstall on the same machine: revoke its active device, if any, and return its id.

        Like every revoke it deletes the device's bindings, removal and purge rows (T-084 D10.1: siblings are
        not carried over to the new device).

        System action during pairing; the fingerprint is ``SHA256(MachineGuid || install_salt)``
        (02 §7.1), which only that machine can produce.
        """
        ...

    async def list_all(self, actor: Actor) -> list[DeviceSummary]:
        """Every device, for the operator CLI (``system`` only, else ``NotFound``)."""
        ...

    async def of_parent(self, parent_id: uuid.UUID, actor: Actor) -> list[DeviceSummary]:
        """Every device of one family, by id, for account deletion (``system`` only, else ``NotFound``)."""
        ...

    async def idle_before(self, cutoff: datetime, limit: int) -> list[uuid.UUID]:
        """Active devices with no binding whose last heartbeat (or, never seen, latest removal) is at or before
        ``cutoff``: the idle timeout (T-094). At most ``limit``, by id."""
        ...

    async def is_idle(self, device_id: uuid.UUID, cutoff: datetime) -> bool:
        """``idle_before``'s test for one device: asked again after ``lock_active`` (review #140)."""
        ...

    async def lock_active(self, device_id: uuid.UUID) -> bool:
        """Lock an active device's row until the commit (PostgreSQL ``FOR UPDATE``). False if not active.

        Taken before deciding to revoke an idle PC, so two ``done`` acks or an ack and the idle sweep
        cannot both miss, or both make, the decision (review #140)."""
        ...

    async def revoke(self, device_id: uuid.UUID, actor: Actor) -> bool:
        """Set an active device to ``revoked``; True only if this call changed it (so audit once).

        ``system`` (operator CLI, pairing): any device; ``parent``: only their own devices
        (else False, nothing changes); other roles: ``NotFound``. A revoke deletes the device's
        ``device_profile``, ``device_removal`` (T-094) and ``history_purge`` (T-046) rows in the same
        transaction, because a status change does not trigger the cascade.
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


@dataclass(frozen=True)
class FamilyBinding:
    """One child on one active PC of the acting parent, for the "Child profiles" page.

    Owner: SV-Server · Task: T-095, T-123
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    pc_number: int
    last_seen: datetime | None
    flags: tuple[str, ...] = ()  # of the last heartbeat


class ProfileRepo(Protocol):
    """``device_profile``: which children a device serves (T-084 §3.1).

    Owner: SV-Server · Task: T-094
    """

    async def bound_children(self, device_id: uuid.UUID) -> tuple[uuid.UUID, ...]:
        """The children bound to an **active** device, ordered by id; empty = idle or revoked."""
        ...

    async def bind(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> bool:
        """Insert one binding of an active device; False when child and device are not of one family (T-110).

        The caller holds ``devices.lock_active`` and has checked the pairing code, the cap and that the
        pair is not bound yet (a second insert would break the primary key).
        """
        ...

    async def unbind(self, device_id: uuid.UUID, child_id: uuid.UUID, actor: Actor) -> bool:
        """Delete one binding of an active device the ``parent`` owns. False when no row matched.

        Ownership is checked in the statement itself. ``system`` (account deletion, T-046) may unbind any
        active device; any other role raises ``NotFound``.
        """
        ...

    async def bindings_of_parent(self, parent_id: uuid.UUID, actor: Actor) -> list[tuple[uuid.UUID, uuid.UUID]]:
        """``(device_id, child_id)`` of every binding of the family's active devices (account deletion, T-046).

        ``system`` only; any other role raises ``NotFound``.
        """
        ...

    async def record_versions(self, device_id: uuid.UUID, versions: Mapping[uuid.UUID, int]) -> None:
        """Store each child's reported policy version on its binding; ids that are not bound are ignored."""
        ...

    async def devices_of(self, child_id: uuid.UUID, actor: Actor) -> tuple[uuid.UUID, ...]:
        """The **active** devices the child is bound to, ordered by id (T-046: who must purge).

        A parent sees only their own devices (empty for another family's child); ``system`` sees all;
        any other role raises ``NotFound``.
        """
        ...

    async def list_of_family(self, actor: Actor) -> list[FamilyBinding]:
        """Every binding of the parent's **active** devices, by number (T-095). ``NotFound`` for other roles."""
        ...


@dataclass(frozen=True)
class RemovalRecord:
    """One ``device_removal`` row: a child the PC must still erase (T-084 §3.10).

    Owner: SV-Server · Task: T-094
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    created_at: datetime
    last_cmd_id: uuid.UUID | None
    last_issued_at: datetime | None
    rejected_at: datetime | None
    done_at: datetime | None


class RemovalRepo(Protocol):
    """``device_removal``: drives the signed ``deprovision`` until the PC reports ``done`` (T-094).

    Written only by the server itself (unbind, ack, heartbeat): no actor, the callers already checked
    who may touch the device. The one read for a person, ``open_of_family``, takes the actor.
    """

    async def open_of_family(self, actor: Actor) -> list[RemovalRecord]:
        """The open removals on the parent's **active** devices, oldest first (T-095). ``NotFound`` for other roles."""
        ...

    async def upsert(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
        """Open (or re-open) the removal of the pair: ``created_at = now``, every other column cleared."""
        ...

    async def delete_pending(self, device_id: uuid.UUID, child_id: uuid.UUID) -> bool:
        """A new bind of the pair cancels its open removal (for ``POST /devices/{did}/profiles``)."""
        ...

    async def open_for_device(self, device_id: uuid.UUID) -> list[RemovalRecord]:
        """The removals of the device with ``done_at IS NULL``, oldest first."""
        ...

    async def mint(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        old_cmd_id: uuid.UUID | None,
        new_cmd_id: uuid.UUID,
        now: datetime,
    ) -> bool:
        """Record a new command for an open removal if its last one is still ``old_cmd_id`` (no race).

        Sets ``last_cmd_id``, ``last_issued_at = now`` and clears ``rejected_at``. True if it won.
        """
        ...

    async def close(
        self, device_id: uuid.UUID, cmd_id: uuid.UUID, result: str, code: str, now: datetime
    ) -> RemovalRecord | None:
        """Apply the agent's answer to the open removal whose last command is ``cmd_id`` on ``device_id``.

        ``done`` sets ``done_at``. ``rejected`` clears the command (a refused one is never re-sent); with
        a code other than ``expired`` it also sets ``rejected_at``, so the next one waits (D3). None when
        no row matched.
        """
        ...

    async def clear_wait(self, device_id: uuid.UUID) -> None:
        """The agent changed version: stop waiting after its refusals (D3)."""
        ...

    async def open_count(self, device_id: uuid.UUID) -> int: ...


@dataclass(frozen=True)
class PurgeRecord:
    """One ``history_purge`` row: a PC that must still clear a child's queued data (T-046).

    Owner: SV-Server · Task: T-046
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    requested_at: datetime
    last_cmd_id: uuid.UUID | None
    last_issued_at: datetime | None
    rejected_at: datetime | None


class PurgeRepo(Protocol):
    """``history_purge``: drives the signed ``purge`` and closes the ingest gate until ``done`` (T-046).

    The mirror of ``RemovalRepo``, written only by the server itself (the parent's clear-history route
    after its ownership check, heartbeat, ack, unbind): no actor. ``done`` deletes the row.
    """

    async def upsert(self, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime) -> None:
        """Open (or re-open) the purge of the pair: ``requested_at = now``, every other column cleared."""
        ...

    async def open_for_device(self, device_id: uuid.UUID) -> list[PurgeRecord]:
        """The device's purges, oldest request first."""
        ...

    async def open_children(self, device_id: uuid.UUID) -> set[uuid.UUID]:
        """The children whose uploads from this device are refused now (the ingest gate)."""
        ...

    async def mint(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        old_cmd_id: uuid.UUID | None,
        new_cmd_id: uuid.UUID,
        now: datetime,
    ) -> bool:
        """As ``RemovalRepo.mint``: record a new command if the last one is still ``old_cmd_id``."""
        ...

    async def close(
        self, device_id: uuid.UUID, cmd_id: uuid.UUID, result: str, code: str, now: datetime
    ) -> PurgeRecord | None:
        """Apply the answer to the purge whose last command is ``cmd_id`` on ``device_id``.

        ``done`` deletes the row (the gate opens). ``rejected`` clears the command; a code other than
        ``expired`` also sets ``rejected_at`` (the next try waits). None when no row matched.
        """
        ...

    async def clear_wait(self, device_id: uuid.UUID) -> None:
        """The agent changed version: stop waiting after its refusals."""
        ...

    async def delete(self, device_id: uuid.UUID, child_id: uuid.UUID) -> bool:
        """Drop the pair's purge (an unbinding: the ``deprovision`` erases more). True if a row went."""
        ...


class HistoryRepo(Protocol):
    """A child's history: ``usage_event``, ``daily_rollup``, ``child_request`` (T-046)."""

    async def start_clear(self, child_id: uuid.UUID, now: datetime, actor: Actor) -> bool:
        """Mark the child "clearing" and delete its rollups and requests if ``actor`` is its parent.

        False (nothing changed) otherwise. Ownership is checked in the transaction first (anti-IDOR,
        04 §5.5); any other role is ``NotFound``. The events follow in batches (``delete_cleared_events``).
        The child's profile, policies, bindings, commands and pairing codes stay.
        """
        ...

    async def delete_cleared_events(self, limit: int, actor: Actor, child_id: uuid.UUID | None = None) -> int:
        """``system`` only: delete up to ``limit`` events of children marked "clearing" (only ``child_id``'s
        if given); a batch that finds fewer clears the mark, so the child's uploads are accepted again."""
        ...

    async def start_clear_of_marked(self, parent_id: uuid.UUID, now: datetime, actor: Actor) -> None:
        """``start_clear`` for every child of an account marked for deletion (``system`` only, T-125)."""
        ...

    async def clearing_among(self, child_ids: set[uuid.UUID], actor: Actor) -> set[uuid.UUID]:
        """``system`` only: which of ``child_ids`` still have events being deleted (ingest gate, rollup)."""
        ...


class RetentionRepo(Protocol):
    """Batch deletes of the hourly retention job (T-046 §3.4). ``system`` only, else ``NotFound``.

    Each method deletes at most ``limit`` rows in one statement and returns how many it deleted, so the
    job holds SQLite's write lock a few milliseconds per batch.
    """

    async def delete_events_before(self, ts: datetime, limit: int, actor: Actor) -> int: ...

    async def delete_rollups_before(self, day: date, limit: int, actor: Actor) -> int: ...

    async def delete_requests_before(self, ts: datetime, limit: int, actor: Actor) -> int:
        """``child_request`` rows created before ``ts``, in any status (D4)."""
        ...

    async def delete_replaced_policies(self, before: datetime, limit: int, actor: Actor) -> int:
        """Versions replaced by a later version of the same child issued before ``before``; never the latest."""
        ...

    async def delete_commands_before(self, ts: datetime, limit: int, actor: Actor) -> int: ...

    async def delete_done_removals(self, limit: int, actor: Actor) -> int: ...

    async def delete_expired_sessions(self, now: datetime, limit: int, actor: Actor) -> int: ...

    async def delete_expired_codes(self, before: datetime, limit: int, actor: Actor) -> int:
        """Pairing codes whose ``expires_at`` is before ``before`` (used or not)."""
        ...


class EnrollCodeRepo(Protocol):
    """Rows are found only by ``SHA256(code)``: knowing the code is the authorization."""

    async def add(self, code_hash: str, child_id: uuid.UUID, created_at: datetime, expires_at: datetime) -> None: ...

    async def get(self, code_hash: str) -> EnrollCodeRecord | None: ...

    async def mark_used(self, code_hash: str, used_at: datetime) -> bool:
        """Atomic ``UPDATE … WHERE used_at IS NULL``: True for exactly one caller (single use)."""
        ...

    async def delete_unused_of_parent(self, parent_id: uuid.UUID, actor: Actor) -> int:
        """The family's pairing codes not used yet (account deletion, T-046): nobody can pair a PC any more.

        ``system`` only; any other role raises ``NotFound``.
        """
        ...

    async def delete_unused_of_child(self, child_id: uuid.UUID, actor: Actor) -> int:
        """The same for one child of the ``parent`` (T-111); any other role raises ``NotFound``."""
        ...


class RefreshTokenRepo(Protocol):
    """Rows are found only by ``SHA256(token)``: the hash is the credential, so no actor is needed."""

    async def add(self, token_hash: str, device_id: uuid.UUID, family_id: uuid.UUID, expires_at: datetime) -> None: ...

    async def get(self, token_hash: str) -> RefreshTokenRecord | None: ...

    async def mark_used(self, token_hash: str) -> bool:
        """Atomic ``UPDATE … WHERE used = false``: True for exactly one caller (single use)."""
        ...

    async def delete_of_device(self, device_id: uuid.UUID) -> int:
        """Delete every refresh token of a device (operator revocation); how many."""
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

    ``parent``: own children; ``child-view``: its own child; ``system``:
    ``NotFound``: the operator reads no policy through the application (T-085 §3.10).
    A child the actor may not see looks exactly like a child without a policy.
    """

    async def latest_version(self, child_id: uuid.UUID, actor: Actor) -> int:
        """The highest ``version``, or 0 when there is none (heartbeat ``latest_policy_version``)."""
        ...

    async def latest(self, child_id: uuid.UUID, actor: Actor) -> PolicyRecord | None:
        """The policy with the highest ``version``, or ``None`` (``GET /policy`` → 404)."""
        ...

    async def add(self, actor: Actor, child: ChildRecord, policy: NewPolicy) -> None:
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

    async def existing(self, eids: Sequence[uuid.UUID]) -> set[uuid.UUID]:
        """The ``eid``s among ``eids`` already stored (a read; used to tell a pure resend from new rows)."""
        ...


class EventQuota(Protocol):
    """Accepted usage events per device per server day (``infra.event_quota.DailyEventQuota``, T-040)."""

    def reserve(self, device_id: uuid.UUID, day: date, count: int) -> bool:
        """Atomically count ``count`` events if they fit; False (nothing counted) if they would not."""
        ...

    def release(self, device_id: uuid.UUID, day: date, count: int) -> None:
        """Give back reserved events that were not stored."""
        ...


ChainBreak = Literal["hash_mismatch", "link_broken", "bad_genesis"]


@dataclass(frozen=True)
class ChainReport:
    """Result of walking the audit hash chain (``AuditRepo.verify_chain``, F4.4).

    ``rows``, ``first_seq``, ``last_seq`` and ``last_hash`` describe the intact prefix of the chain
    (all of it when ``ok``; ``None`` when that prefix is empty). ``last_hash`` is what the operator
    records as an anchor. When the chain is broken, ``broken_seq`` is the first row that fails and
    ``reason`` says why: ``bad_genesis`` (the first row does not link to 32 zero bytes: rows were cut
    from the start), ``link_broken`` (its ``prev_hash`` is not the hash of the row before it: a row
    was deleted, or the row before was rewritten with a recomputed hash), ``hash_mismatch`` (its
    content no longer hashes to its ``hash``: the row was edited). Holds no row content.

    Owner: SV-Server · Task: T-047
    """

    ok: bool
    rows: int
    first_seq: int | None
    last_seq: int | None
    last_hash: bytes | None
    broken_seq: int | None
    reason: ChainBreak | None


@dataclass(frozen=True)
class AuditRow:
    """One stored audit row without its hashes (what a page may show, T-047)."""

    seq: int
    ts: datetime  # timezone-aware, UTC
    actor_id: uuid.UUID | None
    actor_role: str
    ip: str | None
    action: str
    target: str
    old_value: dict[str, Any] | None
    new_value: dict[str, Any] | None


@dataclass(frozen=True)
class AuditPage:
    """A page of a child's audit rows, newest first.

    ``has_more``: older rows exist (the next page starts below the last ``seq`` shown).
    ``chain_intact``: every shown row hashes to its ``hash`` and links to its two neighbours in the
    whole chain (family-wide check of the neighbours' hashes only, never their content).
    """

    rows: tuple[AuditRow, ...]
    has_more: bool
    chain_intact: bool


@dataclass(frozen=True)
class ChildNoticeRow:
    """One notice the child may read (NT5, T-108): a time and a code, no other column of the audit row."""

    ts: datetime  # timezone-aware, UTC
    action_code: str


class RollupRepo(Protocol):
    """Reads ``usage_event`` and rewrites ``daily_rollup`` (T-041). ``system`` only, else ``NotFound``."""

    async def children_with_events(self, since: datetime, actor: Actor) -> list[uuid.UUID]:
        """Children with at least one event at ``since`` or later (index ``ix_usage_event_ts``)."""
        ...

    async def policy_tz(self, child_id: uuid.UUID, actor: Actor) -> str | None:
        """``tz`` of the child's latest policy body, or ``None`` when there is no policy."""
        ...

    async def events(self, child_id: uuid.UUID, start: datetime, end: datetime, actor: Actor) -> list[RollupEvent]:
        """The child's events with ``start <= ts < end``."""
        ...

    async def replace(
        self,
        child_id: uuid.UUID,
        first: date,
        last: date,
        totals: Mapping[tuple[date, str, str], tuple[int, int]],
        actor: Actor,
    ) -> None:
        """Delete the child's rows of ``first..last`` and insert ``totals`` (``(sec, count)``) in their place."""
        ...


class ReportRepo(Protocol):
    """Read side of the dashboard report. Every method is ``NotFound`` unless ``actor`` owns ``child_id``."""

    async def totals(
        self, child_id: uuid.UUID, first: date, last: date, types: frozenset[str], actor: Actor
    ) -> list[UsageTotal]: ...

    async def pending_requests(self, child_id: uuid.UUID, limit: int, actor: Actor) -> list[RequestRecord]:
        """``status = 'pending'``, oldest first."""
        ...

    async def devices(self, child_id: uuid.UUID, actor: Actor) -> list[DeviceRow]:
        """The child's ``active`` devices, in a stable order."""
        ...

    async def profile(self, child_id: uuid.UUID, actor: Actor) -> ChildProfile: ...


@dataclass(frozen=True)
class ExportProfile:
    """The child's own columns, still encrypted (``CHILD_DISPLAY_NAME``, ``CHILD_BIRTH_YEAR``)."""

    name_enc: str
    birth_year_enc: str
    age_preset: str


@dataclass(frozen=True)
class ExportDevice:
    """An active PC the child is bound to. ``device_id`` only maps events to ``pc_number``: it is not exported."""

    device_id: uuid.UUID
    pc_number: int
    bound_since: datetime
    last_seen: datetime | None
    agent_version: str | None
    flags: tuple[str, ...]


@dataclass(frozen=True)
class ExportCommand:
    kind: str
    created_at: datetime
    not_after: datetime
    status: str
    result: str | None
    code: str | None


@dataclass(frozen=True)
class ExportEvent:
    """One usage event; ``eid`` and ``device_id`` are for paging and the PC number, not exported."""

    eid: uuid.UUID
    ts: datetime
    device_id: uuid.UUID
    type: str
    subject: str
    duration_sec: int
    policy_id: uuid.UUID


class ExportRepo(Protocol):
    """Reads for the parent's export of one child (T-125). ``NotFound`` unless ``actor`` is the child's parent.

    ``*_page``: at most ``limit`` rows after the row ``after`` (``None``: from the start), in a fixed order.
    Each call checks the owner again, so an export stops when the child is deleted meanwhile.
    """

    async def profile(self, child_id: uuid.UUID, actor: Actor) -> ExportProfile: ...

    async def devices(self, child_id: uuid.UUID, actor: Actor) -> list[ExportDevice]: ...

    async def policy_versions(self, child_id: uuid.UUID, actor: Actor) -> list[tuple[int, datetime]]:
        """``(version, issued_at)`` of every stored policy, oldest first."""
        ...

    async def requests(self, child_id: uuid.UUID, actor: Actor) -> list[StoredRequest]: ...

    async def commands(self, child_id: uuid.UUID, actor: Actor) -> list[ExportCommand]: ...

    async def totals_page(
        self, child_id: uuid.UUID, after: UsageTotal | None, limit: int, actor: Actor
    ) -> list[UsageTotal]: ...

    async def events_page(
        self, child_id: uuid.UUID, after: ExportEvent | None, limit: int, actor: Actor
    ) -> list[ExportEvent]: ...


class CommandRepo(Protocol):
    """Urgent commands. Every read is bound to a device the caller already authenticated or owns."""

    async def add(self, device: DeviceRecord, command: NewCommand) -> None:
        """Store a ``pending`` command. Takes a ``DeviceRecord``, which only ``devices.get_owned`` hands
        a parent (anti-IDOR by type, as ``PolicyRepo.add``)."""
        ...

    async def pending_for_device(self, device_id: uuid.UUID, now: datetime, limit: int) -> list[CommandRecord]:
        """``pending`` commands of the device with ``not_after > now``, oldest first, at most ``limit``."""
        ...

    async def expire_pending(self, device_id: uuid.UUID, child_id: uuid.UUID) -> int:
        """End the child's ``pending`` commands on that PC (an unbinding, T-112): a new binding must not
        deliver them. Returns the row count; a late ack still wins."""
        ...

    async def ack(self, cmd_id: uuid.UUID, device_id: uuid.UUID, result: str, code: str, now: datetime) -> bool:
        """One conditional ``UPDATE … WHERE id AND device_id AND status <> 'acked'``: the first answer wins.
        An expired but not yet acked row is acked too (the truth wins over the lazy expiry).
        True if this call changed a row; the caller must not reveal that to the agent (D4)."""
        ...

    async def get_owned(self, cmd_id: uuid.UUID, device: DeviceRecord) -> CommandRecord:
        """The command if it belongs to ``device`` (already checked as owned); ``NotFound`` otherwise."""
        ...


class RequestRepo(Protocol):
    """Child requests (NT3, T-048). A parent reaches a request only through its own child."""

    async def add(self, device: DeviceRecord, request: NewRequest) -> tuple[bool, StoredRequest]:
        """Insert for the authenticated ``device``: ``(True, row)``. If the ``eid`` exists: ``(False, stored row)``,
        whatever device sent it; the caller compares device and payload (409, never the stored state).
        ``RequestPending`` if the child already has a pending ``more_time``."""
        ...

    async def count_pending(self, child_id: uuid.UUID, kind: str) -> int: ...

    async def pending_more_time(self, child_id: uuid.UUID) -> StoredRequest | None:
        """The child's one pending ``more_time`` (the partial unique index allows no second), if any."""
        ...

    async def get_owned(self, child_id: uuid.UUID, request_id: uuid.UUID, actor: Actor) -> StoredRequest:
        """The request if it is ``child_id``'s and ``actor`` is that child's parent; ``NotFound`` otherwise."""
        ...

    async def decide(
        self, request_id: uuid.UUID, status: str, code: str, cmd_id: uuid.UUID | None, now: datetime
    ) -> bool:
        """One conditional ``UPDATE … WHERE status = 'pending'``: True if this call decided it (one winner)."""
        ...

    async def due_for_expiry(
        self, actor: Actor, more_time_before: datetime, wrong_block_before: datetime, limit: int
    ) -> list[StoredRequest]:
        """Pending requests created at or before the cut-off of their kind (the same instant ``DecideRequest``
        treats as expired), oldest first. ``system`` only."""
        ...

    async def undelivered_approvals(self, actor: Actor, before: datetime, limit: int) -> list[StoredRequest]:
        """Approved requests whose command is still unacked with ``not_after < before``, no notice yet, and
        an active PC: an ``add_minutes`` that never reached it (spec T-048 §2.3). ``system`` only."""
        ...

    async def mark_notice(self, request_id: uuid.UUID, cmd_id: uuid.UUID) -> bool:
        """Set ``notice_cmd_id`` if it is still NULL; True if this call set it."""
        ...


class CommandPusher(Protocol):
    """Hands a signed command to the WebSocket of a connected device (``infra.ws_hub``, T-044).

    ``push`` only queues the frame: it never waits on the network, so a slow or dead agent cannot
    hold up the parent's request. ``False`` means "not delivered now" (no connection, full queue):
    the command stays ``pending`` and the next heartbeat carries it.
    """

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool: ...


@dataclass(frozen=True)
class PruneResult:
    """What ``AuditRepo.prune_before`` deleted: how many rows, and the ``seq``/``hash`` of the last one (T-046 D3)."""

    rows: int
    last_seq: int | None
    last_hash: bytes | None


RETENTION_PRUNED = "audit.retention_pruned"  # the chained anchor row the 1-year retention leaves (T-046 D3)
RETENTION_TARGET = "system:audit"  # the anchor row's target: latest_prune reads it by index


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
        """Append one hash-chained row (05 §3.4); only ``parent``/``system`` actors. No floats."""
        ...

    async def exists_since(self, action: str, target: str, since: datetime) -> bool:
        """True if a row with this ``action`` and ``target`` was written at ``since`` or later (T-012)."""
        ...

    async def verify_chain(self, batch: int = 1000) -> ChainReport:
        """Walk the whole chain in ``seq`` order, ``batch`` rows at a time, and report the first break (T-047).

        After the 1-year retention (T-046 D3) the first row is no longer the genesis row: it must then link
        to the ``through_hash`` of the newest ``audit.retention_pruned`` row, otherwise ``bad_genesis``.
        """
        ...

    async def prune_before(self, ts: datetime, limit: int) -> PruneResult:
        """Delete the oldest rows (``seq`` order) written before ``ts``, at most ``limit``, a prefix only (T-046).

        The caller appends the ``audit.retention_pruned`` anchor in the same transaction. The database
        trigger refuses any row younger than 364 days, whatever the caller asks.
        """
        ...

    async def latest_prune(self) -> tuple[int, bytes] | None:
        """``(through_seq, through_hash)`` of the newest ``audit.retention_pruned`` row, or ``None``."""
        ...

    async def hash_of(self, seq: int) -> bytes | None:
        """The ``hash`` stored for row ``seq``, or ``None`` if there is none (anchor check, T-047 D8)."""
        ...

    async def missing_triggers(self) -> tuple[str, ...]:
        """Names of the append-only triggers (T-047 D1) no longer installed; ``()`` when all are there."""
        ...

    async def page_for_child(
        self, actor: Actor, child_id: uuid.UUID, before_seq: int | None = None, limit: int = 50
    ) -> AuditPage:
        """The rows about ``child_id``, newest first, ``seq < before_seq``: ``child:<id>`` and ``device:<d>``.

        For the parent, ``<d>`` is every PC of the family, removed or shared ones included; for the
        ``child-view``, only the PCs bound to that child now (review #138 B3).

        ``limit`` is 1–100. Only the child's own parent, or the ``child-view`` of that child, may read
        it: anyone else gets ``NotFound`` (04 §5.5). No admin branch (T-085 §3.10 item 2).
        """
        ...

    async def notices_for_child(
        self, actor: Actor, device_id: uuid.UUID, child_id: uuid.UUID, limit: int
    ) -> tuple[ChildNoticeRow, ...]:
        """The newest ``limit`` (1-50) notices this PC may show ``child_id``, in log order (NT5, T-108).

        Clock and quota notices: rows of this PC only, from the time the child was bound to it.
        ``device.profile_unbound``: every row about the child. ``NotFound`` unless ``actor`` is the
        ``child-view`` of that child and the child is bound to the active device (04 §5.5).
        """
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

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None: ...

    async def begin(self) -> None:
        """Start the transaction now (on SQLite: wait for the write lock), so a clock read right after
        it is not older than the lock; otherwise the transaction starts with the first statement."""
        ...

    async def commit(self) -> None: ...
