"""Dev-only: print a pairing code, so pairing can be demoed before the dashboard exists (T-011).

    uv run python tools/dev_enroll_code.py --demo              # demo parent + child "An" (reused)
    uv run python tools/dev_enroll_code.py --child <child-id>  # an existing child
    uv run python tools/dev_enroll_code.py --demo-policy       # next signed policy of the demo child

``--demo-policy`` (T-012) stands in for the parent's policy editor (T-020): it builds the body
with the shared ``PolicyBody``, signs it with the server's policy key (``OGK_POLICY_KEY_FILE`` /
``OGK_POLICY_KID``, the key the agents pinned at pairing) and stores it as the next version, so
the VM demo can show heartbeat → ``GET /policy`` 200 → 304, and again 200 after a second run.
It runs only with ``OGK_ENV=dev`` (fail closed); pairing codes still only refuse ``prod`` (T-050).

The code is issued through the real use case (``IssueEnrollCode``) on behalf of the child's parent,
so pairing records that parent's consent exactly as the dashboard will (T-050 ``/enroll-codes``).
Reads ``OGK_DATABASE_URL`` (default ``sqlite+aiosqlite:///./ogk.db``); run ``alembic upgrade head``
first. Refuses ``OGK_ENV=prod``: real codes come from the parent, not from a shell on the server.
Demo data uses the reserved ``.example`` domain (forbidden list 5) and placeholder "encrypted"
fields until AES-GCM exists (T-051).

Owner: SV-Server · Task: T-011, T-012
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import os
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ogk_core.crypto.signing import sign
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.enroll import ENROLL_CODE_TTL, IssueEnrollCode
from ogk_server.application.ports import Actor
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Child, Parent, Policy
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import KeyFileError, Settings, SigningKey, load_signing_key
from pydantic import ValidationError
from sqlalchemy import func, make_url, select

DEFAULT_DATABASE_URL = "sqlite+aiosqlite:///./ogk.db"  # same default as ogk_server.settings.Settings
DEMO_EMAIL = "demo-parent@ogk.example"
DEMO_BIRTH_YEAR = 2016  # the 9-year-old persona "An" (01 §3)
DEMO_PARENT_DISPLAY = "Mẹ"  # shown to the child as "set by" (NT4)
DEMO_POLICY_LIFETIME = timedelta(days=7)


async def _demo_family(db: Database) -> tuple[uuid.UUID, uuid.UUID]:
    """(parent_id, child_id) of the demo family, created on first use and reused afterwards."""
    email_hash = hashlib.sha256(DEMO_EMAIL.encode()).hexdigest()
    async with db.sessions() as session, session.begin():
        parent = await session.scalar(select(Parent).where(Parent.email_hash == email_hash))
        if parent is None:
            parent = Parent(
                email_enc="dev-placeholder", email_hash=email_hash, pw_hash="!", account_name_enc=DEMO_PARENT_DISPLAY
            )
            session.add(parent)
            await session.flush()
        child = await session.scalar(select(Child).where(Child.parent_id == parent.id).limit(1))
        if child is None:
            child = Child(parent_id=parent.id, display_name_enc="An", birth_year=DEMO_BIRTH_YEAR)
            session.add(child)
            await session.flush()
        return parent.id, child.id


async def _parent_of(db: Database, child_id: uuid.UUID) -> uuid.UUID | None:
    async with db.sessions() as session:
        return await session.scalar(select(Child.parent_id).where(Child.id == child_id))


async def issue(database_url: str, child_id: uuid.UUID | None) -> tuple[str, uuid.UUID]:
    """A fresh code for ``child_id`` (or the demo child); ``LookupError`` if the child does not exist."""
    db = Database(database_url)
    try:
        if child_id is None:
            parent_id, child_id = await _demo_family(db)
        else:
            found = await _parent_of(db, child_id)
            if found is None:
                raise LookupError(child_id)
            parent_id = found
        clock = SystemClock()
        code = await IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)(Actor.parent(parent_id), child_id)
        return code, child_id
    finally:
        await db.dispose()


def _rfc3339(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def demo_policy_body(child_id: uuid.UUID, version: int, issued_at: datetime) -> dict[str, Any]:
    """A small but complete policy: 1 h 30 on weekdays, no screen 22:00-06:00, games 45 min.

    Domains are reserved ``.example`` names only (forbidden list 5).
    """
    night = Schedule.night_lock().to_b64()
    body = {
        "policy_id": str(uuid.uuid4()),
        "child_id": str(child_id),
        "version": version,
        "issued_at": _rfc3339(issued_at),
        "expires_at": _rfc3339(issued_at + DEMO_POLICY_LIFETIME),
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": night, "weekend": night},
        "budgets": [{"category": "games", "minutes": 45}],
        "apps": [],
        "domains": [
            {"suffix": "games.example", "category": "games", "verdict": "limit"},
            {"suffix": "adult.example", "category": "adult", "verdict": "block"},
        ],
        "category_verdicts": {"uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": DEMO_PARENT_DISPLAY, "at": _rfc3339(issued_at)},
    }
    return PolicyBody.model_validate(body).model_dump(mode="json")


async def publish_demo_policy(database_url: str, key: SigningKey) -> tuple[int, uuid.UUID]:
    """Sign and store the demo child's next policy version; (version, child_id)."""
    db = Database(database_url)
    try:
        parent_id, child_id = await _demo_family(db)
        issued_at = SystemClock().wall().replace(microsecond=0)
        async with db.sessions() as session, session.begin():
            latest = await session.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id))
            version = (latest or 0) + 1
            envelope = sign(key.private, demo_policy_body(child_id, version, issued_at), key.kid)
            session.add(
                Policy(
                    child_id=child_id,
                    version=version,
                    body=envelope.body,
                    signature=base64.b64decode(envelope.sig),
                    kid=key.kid,
                    issued_at=issued_at,
                    expires_at=issued_at + DEMO_POLICY_LIFETIME,
                    created_by=parent_id,
                )
            )
        return version, child_id
    finally:
        await db.dispose()


def _server_policy_key() -> SigningKey | None:
    """The policy key from the server's own ``OGK_*`` settings; None (and a message) if unusable."""
    try:
        settings = Settings()
        return SigningKey(settings.policy_kid, load_signing_key(settings.policy_key_file))
    except (ValidationError, KeyFileError) as exc:
        reason = "missing or invalid settings" if isinstance(exc, ValidationError) else str(exc)
        print(
            f"refused: {reason}. Set the server's OGK_POLICY_KEY_FILE, OGK_POLICY_KID (and the token key settings) "
            "as for the server: agents verify policies with the key they pinned at pairing",
            file=sys.stderr,
        )
        return None


def describe_database(url: str) -> str:
    """Where the code goes, for the operator: the absolute SQLite file, or the URL without password.

    The usual "404 enroll_code_not_found" in a demo is the CLI and the server using different files.
    """
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        return str(Path(parsed.database).resolve()) if parsed.database else ":memory:"
    return parsed.render_as_string(hide_password=True)


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dev only: print a one-time pairing code (10 minutes).")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true", help="use (or create) the demo parent and child")
    target.add_argument("--child", type=uuid.UUID, help="id of an existing child")
    target.add_argument("--demo-policy", action="store_true", help="sign and store the demo child's next policy")
    return parser.parse_args(argv)


def _database_url() -> str:
    url = os.environ.get("OGK_DATABASE_URL")
    if url is None:
        print(
            "warning: OGK_DATABASE_URL is not set, using ./ogk.db — the server must use the same file", file=sys.stderr
        )
    return url or DEFAULT_DATABASE_URL


def _demo_policy(database_url: str) -> int:
    key = _server_policy_key()
    if key is None:
        return 2
    version, child_id = asyncio.run(publish_demo_policy(database_url, key))
    print(f"Demo policy v{version} for child {child_id} (kid {key.kid}, valid {DEMO_POLICY_LIFETIME.days} days)")
    print(f"db: {describe_database(database_url)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)
    if os.environ.get("OGK_ENV") == "prod":
        print("refused: OGK_ENV=prod — pairing codes and policies come from the parent's dashboard", file=sys.stderr)
        return 2
    if args.demo_policy and os.environ.get("OGK_ENV") != "dev":
        # Fail closed: it signs with the key every agent pins; the server treats anything else as prod.
        print(
            "refused: --demo-policy runs only with OGK_ENV=dev (it signs with the server's policy key)", file=sys.stderr
        )
        return 2
    database_url = _database_url()
    if args.demo_policy:
        return _demo_policy(database_url)
    try:
        code, child_id = asyncio.run(issue(database_url, args.child))
    except LookupError:
        print(f"no child with id {args.child}", file=sys.stderr)
        return 1
    minutes = int(ENROLL_CODE_TTL.total_seconds() // 60)
    print(f"Pairing code: {code}   (child {child_id}, valid {minutes} minutes, single use)")
    print(f"db: {describe_database(database_url)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
