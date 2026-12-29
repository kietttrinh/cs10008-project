"""STRIDE I "Server DB leak": reading the database file shows no email, name or birth year (spec T-051 §2.5).

Owner: SV-Server · Task: T-051
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from ogk_server.application.ports import EncryptedColumn
from ogk_server.infra.db import Database
from ogk_server.infra.models import Child, Parent
from sqlalchemy import select

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import OpenSession
    from fastapi import FastAPI
    from ogk_server.settings import Settings

    Call = Callable[..., Awaitable[httpx.Response]]

EMAIL = "lan.leak@ogk.example"
CHILD_NAME = "Bình Minh"
BIRTH_YEAR = 2017


async def _parent(app: FastAPI, db: Database) -> uuid.UUID:
    pid, cipher = uuid.uuid4(), app.state.field_cipher
    async with db.sessions() as session, session.begin():
        session.add(
            Parent(
                id=pid,
                email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, EMAIL),
                email_hash=app.state.email_hasher.hash(EMAIL),
                pw_hash="x",
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Mẹ Lan"),
            )
        )
    return pid


def _file_bytes(settings: Settings) -> bytes:
    """The database file and its write-ahead log, as someone who copies the files would read them."""
    path = Path(settings.database_url.removeprefix("sqlite+aiosqlite:///"))
    return b"".join(p.read_bytes() for p in (path, path.with_name(path.name + "-wal")) if p.exists())


async def test_f5_db_file_has_no_clear_text(
    app: FastAPI, call: Call, db: Database, open_session: OpenSession, settings: Settings
) -> None:
    login = await open_session(await _parent(app, db))
    body = {"display_name": CHILD_NAME, "birth_year": BIRTH_YEAR, "child_consent_confirmed": True}
    response = await call("POST", "/api/v1/children", json=body, headers=login.headers(), peer="198.51.100.60")
    assert response.status_code == 201, response.text
    raw = _file_bytes(settings)
    assert raw  # the test really read the files
    for secret in (EMAIL, CHILD_NAME):
        assert secret.encode("utf-8") not in raw, secret
    # Known exception (spec T-051 §8.3): the parent's display name is also inside every signed policy
    # body (``set_by.display``, JSON-escaped), which the agent verifies byte for byte. Only the
    # ``parent.account_name_enc`` column is checked here.
    async with db.sessions() as session:
        child = await session.scalar(select(Child).where(Child.display_name_enc.is_not(None)).limit(1))
        parent = await session.scalar(select(Parent).limit(1))
    assert child is not None and parent is not None
    assert str(BIRTH_YEAR) not in child.birth_year_enc  # four digits appear by chance elsewhere in the file
    assert "Mẹ" not in parent.account_name_enc
