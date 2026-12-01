"""Dev-only: print a pairing code, so pairing can be demoed before the dashboard exists (T-011).

    uv run python tools/dev_enroll_code.py --demo              # demo parent + child "An" (reused)
    uv run python tools/dev_enroll_code.py --child <child-id>  # an existing child

The code is issued through the real use case (``IssueEnrollCode``) on behalf of the child's parent,
so pairing records that parent's consent exactly as the dashboard will (T-050 ``/enroll-codes``).
Reads ``OGK_DATABASE_URL`` (default ``sqlite+aiosqlite:///./ogk.db``); run ``alembic upgrade head``
first. Refuses ``OGK_ENV=prod``: real codes come from the parent, not from a shell on the server.
Demo data uses the reserved ``.example`` domain (forbidden list 5) and placeholder "encrypted"
fields until AES-GCM exists (T-051).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import sys
import uuid

from ogk_server.application.enroll import ENROLL_CODE_TTL, IssueEnrollCode
from ogk_server.application.ports import Actor
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Child, Parent
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select

DEFAULT_DATABASE_URL = "sqlite+aiosqlite:///./ogk.db"  # same default as ogk_server.settings.Settings
DEMO_EMAIL = "demo-parent@ogk.example"
DEMO_BIRTH_YEAR = 2016  # the 9-year-old persona "An" (01 §3)


async def _demo_family(db: Database) -> tuple[uuid.UUID, uuid.UUID]:
    """(parent_id, child_id) of the demo family, created on first use and reused afterwards."""
    email_hash = hashlib.sha256(DEMO_EMAIL.encode()).hexdigest()
    async with db.sessions() as session, session.begin():
        parent = await session.scalar(select(Parent).where(Parent.email_hash == email_hash))
        if parent is None:
            parent = Parent(email_enc="dev-placeholder", email_hash=email_hash, pw_hash="!", account_name_enc="Mẹ")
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


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dev only: print a one-time pairing code (10 minutes).")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true", help="use (or create) the demo parent and child")
    target.add_argument("--child", type=uuid.UUID, help="id of an existing child")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)
    if os.environ.get("OGK_ENV") == "prod":
        print("refused: OGK_ENV=prod — pairing codes come from the parent's dashboard", file=sys.stderr)
        return 2
    try:
        code, child_id = asyncio.run(issue(os.environ.get("OGK_DATABASE_URL", DEFAULT_DATABASE_URL), args.child))
    except LookupError:
        print(f"no child with id {args.child}", file=sys.stderr)
        return 1
    minutes = int(ENROLL_CODE_TTL.total_seconds() // 60)
    print(f"Pairing code: {code}   (child {child_id}, valid {minutes} minutes, single use)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
