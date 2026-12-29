"""Pairing use cases (F4.5, 02 §7.1): issue a one-time code, trade it for a device.

The code is the parent's consent (Law 91/2025/QH15): 40 random bits from ``secrets`` as 8 Crockford
Base32 characters (no 0/O, 1/I/L confusion), shown as ``XXXX-XXXX``, valid 10 minutes, single
use. Only ``SHA256(canonical code)`` is stored; the plain code is returned once and never logged.

Pairing is one transaction: claim the code, revoke the machine's previous device (reinstall),
create the device, issue its first token pair (new family), audit ``consent_recorded``. Any
failure rolls all of it back. Order of checks: unknown → 404, used → 409 (a second use is always
409, even once expired), expired → 410. Concurrent claims are serialized (``BEGIN IMMEDIATE``),
and the conditional ``mark_used`` lets exactly one of them win.

Issuing a code records who issued it and the label of the ``PRIVACY.md`` the server runs with
(``CONSENT_VERSION``, first 16 hex of its SHA-256): audit ``device.enroll_code_issued`` in the same
transaction (spec T-050 §2, T-105). A request carrying any other label (a page built before
``PRIVACY.md`` changed) gets ``ConsentOutdated`` and no code. The parent also confirms that a child
aged 7 or older agrees (T-123); the question is conditional, so it is asked and recorded for every age.

Owner: SV-Server · Task: T-011, T-050, T-094, T-105, T-110, T-123
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import CROCKFORD_ALPHABET, ENROLL_CODE_LEN, EnrollRequest, EnrollResponse

from ogk_server.application.children import ChildConsentRequired
from ogk_server.application.ports import Actor, EnrollCodeRecord, NotFound, TokenIssuer, UnitOfWork
from ogk_server.application.tokens import issue_token_pair

ENROLL_CODE_TTL = timedelta(minutes=10)
PRIVACY_FILE = Path(__file__).resolve().parents[4] / "PRIVACY.md"  # repo root, like settings.DATA_DIR
CONSENT_LABEL_LEN = 16


def consent_version_of(privacy: bytes) -> str:
    """Label of one exact PRIVACY.md text: the first 16 hex of its SHA-256 (CRLF counted as LF)."""
    return hashlib.sha256(privacy.replace(b"\r\n", b"\n")).hexdigest()[:CONSENT_LABEL_LEN]


def load_consent_version(path: Path) -> str:
    """Label of the file at ``path``; a missing file raises, so the server does not start without it."""
    return consent_version_of(path.read_bytes())


# Label of the PRIVACY.md the server runs with, computed rather than written by hand, so editing
# PRIVACY.md never needs a code change and the label cannot drift from the text (spec T-105).
CONSENT_VERSION = load_consent_version(PRIVACY_FILE)


class ConsentOutdated(Exception):
    """409 ``consent_outdated``: the request carries a label other than the current ``CONSENT_VERSION``."""


@dataclass(frozen=True)
class IssuedCode:
    code: str = field(repr=False)  # shown once to the parent, never stored, logged or audited
    expires_at: datetime


class EnrollError(Exception):
    """A pairing code that cannot be used; ``code`` is the stable problem+json code (spec §2)."""

    code = "enroll_error"

    def __init__(self) -> None:
        super().__init__(self.code)


class EnrollCodeNotFound(EnrollError):
    code = "enroll_code_not_found"  # → 404


class EnrollCodeUsed(EnrollError):
    code = "enroll_code_used"  # → 409


class EnrollCodeExpired(EnrollError):
    code = "enroll_code_expired"  # → 410


def enroll_code_hash(canonical_code: str) -> str:
    """What the database holds. ``canonical_code`` is the output of ``normalize_enroll_code``."""
    return hashlib.sha256(canonical_code.encode()).hexdigest()


def require_fresh(code: EnrollCodeRecord, now: datetime) -> None:
    """410 from the very instant ``expires_at``; the caller has already answered a used code (409 first)."""
    if code.expires_at <= now:
        raise EnrollCodeExpired


async def claim_code(uow: UnitOfWork, code: EnrollCodeRecord, now: datetime) -> None:
    """Use up a fresh code; shared by ``/enroll`` and ``BindProfile`` (T-110)."""
    require_fresh(code, now)
    if not await uow.enroll_codes.mark_used(code.code_hash, now):
        raise EnrollCodeUsed  # another request claimed it a moment ago


class IssueEnrollCode:
    """A parent creates a pairing code for one of their children (the parent's consent)."""

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, consent_version: str, ip: str | None, *, child_consent: bool
    ) -> IssuedCode:
        """The code to show the parent, ``XXXX-XXXX``. ``NotFound`` if the actor may not pair this child."""
        if actor.role != "parent":
            raise NotFound  # only a parent can consent: not the child's view, not the system
        if consent_version != CONSENT_VERSION:
            raise ConsentOutdated
        code = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(ENROLL_CODE_LEN))
        async with self._uow as uow:
            child = await uow.children.get_owned(child_id, actor)
            if not child_consent:  # after the ownership check: another family's child stays a 404
                raise ChildConsentRequired
            now = self._clock.wall()
            expires_at = now + ENROLL_CODE_TTL
            await uow.enroll_codes.add(enroll_code_hash(code), child.id, now, expires_at)
            await uow.audit.append(
                actor,
                ip,
                "device.enroll_code_issued",
                f"child:{child.id}",
                new={
                    "expires_at": expires_at.isoformat(),
                    "consent_version": consent_version,
                    "child_consent_confirmed": True,
                },
            )
            await uow.commit()
        half = ENROLL_CODE_LEN // 2
        return IssuedCode(f"{code[:half]}-{code[half:]}", expires_at)


class EnrollDevice:
    """``POST /enroll``: the agent trades a pairing code for its identity and first tokens."""

    def __init__(self, uow: UnitOfWork, tokens: TokenIssuer, clock: Clock, *, server_pubkey: str, kid: str) -> None:
        self._uow = uow
        self._tokens = tokens
        self._clock = clock
        self._server_pubkey = server_pubkey  # base64 of the *policy* public key, pinned by the agent
        self._kid = kid

    async def __call__(self, req: EnrollRequest, ip: str | None) -> EnrollResponse:
        async with self._uow as uow:
            now = self._clock.wall()
            code = await self._claim(uow, enroll_code_hash(req.code), now)  # req.code is canonical
            replaced = await uow.devices.revoke_active_by_fingerprint(req.fingerprint_hash)
            device = await uow.devices.add(
                code.parent_id, code.child_id, req.fingerprint_hash, req.agent_pubkey_bytes()
            )
            pair = await issue_token_pair(uow, self._tokens, self._clock, device.id, uuid.uuid4())
            await uow.audit.append(
                Actor.parent(code.parent_id),  # the parent who issued the code gave the consent
                ip,
                "consent_recorded",
                f"child:{code.child_id}",
                new={"device_id": str(device.id), "replaces_device_id": None if replaced is None else str(replaced)},
            )
            await uow.commit()
        return EnrollResponse(
            **pair.model_dump(),
            device_id=device.id,
            child_id=code.child_id,
            server_pubkey=self._server_pubkey,
            kid=self._kid,
            server_time=now,
        )

    @staticmethod
    async def _claim(uow: UnitOfWork, code_hash: str, now: datetime) -> EnrollCodeRecord:
        code = await uow.enroll_codes.get(code_hash)
        if code is None:
            raise EnrollCodeNotFound
        if code.used_at is not None:
            raise EnrollCodeUsed
        await claim_code(uow, code, now)
        return code
