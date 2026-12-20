"""Encrypt the ``*_enc`` columns and the child's birth year with AES-256-GCM (F5, spec T-051).

Until T-051 the server wrote these columns in clear text (spec T-050 §8 R3). This revision seals
every non-NULL value as ``base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`` with AAD
``table:column:row_id`` and the server's data key (``OGK_DATA_KEY_FILE``), and replaces the
integer ``child.birth_year`` (and its CHECK) by the encrypted ``child.birth_year_enc``.

- The key is read and checked **before** anything changes: a missing or unsafe key file stops
  the upgrade with the database untouched.
- Offline mode (``--sql``) is refused: the rows must be read and the key is needed.
- The format is copied here on purpose (``migrations/env.py`` keeps revisions free of app imports,
  so a revision still runs after the app code moves on). ``test_migrations.py`` decrypts the
  result with the server's ``AesGcmFieldCipher``, so the two copies cannot drift apart.
- SQLite has no transactional DDL in Alembic: copy the database file before upgrading.
- The downgrade decrypts everything back (it needs the same key).

Revision ID: 2bdfe649c67d
Revises: c1aee2860fb3
Create Date: 2026-12-20 16:30:00

Owner: SV-Server · Task: T-051
"""

import base64
import os
import stat
from collections.abc import Callable, Sequence

import sqlalchemy as sa
from alembic import context, op
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

revision: str = "2bdfe649c67d"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "c1aee2860fb3"  # pragma: allowlist secret (Alembic revision id)
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

KEY_LEN, NONCE_LEN, TAG_LEN = 32, 12, 16
# (table, column) of every text column that already holds a value to encrypt in place.
TEXT_COLUMNS = (
    ("parent", "email_enc"),
    ("parent", "account_name_enc"),
    ("parent", "totp_secret_enc"),
    ("child", "display_name_enc"),
    ("device", "hostname_enc"),
)
BIRTH_YEAR_CHECK = "ck_child_birth_year_range"

Transform = Callable[[str, str, object, str], str]


def upgrade() -> None:
    key = _checked_start()
    seal = _sealer(key)
    for table, column in TEXT_COLUMNS:
        _rewrite(table, column, column, seal)
    with op.batch_alter_table("child") as batch:
        batch.add_column(sa.Column("birth_year_enc", sa.String(length=64), nullable=True))
    _rewrite("child", "birth_year", "birth_year_enc", seal)
    with op.batch_alter_table("child") as batch:
        batch.alter_column("birth_year_enc", existing_type=sa.String(length=64), nullable=False)
        batch.drop_constraint(op.f(BIRTH_YEAR_CHECK), type_="check")
        batch.drop_column("birth_year")


def downgrade() -> None:
    key = _checked_start()
    unseal = _unsealer(key)
    with op.batch_alter_table("child") as batch:
        batch.add_column(sa.Column("birth_year", sa.Integer(), nullable=True))
    _rewrite("child", "birth_year_enc", "birth_year", unseal, as_int=True)
    with op.batch_alter_table("child") as batch:
        batch.alter_column("birth_year", existing_type=sa.Integer(), nullable=False)
        batch.create_check_constraint(op.f(BIRTH_YEAR_CHECK), "birth_year BETWEEN 2000 AND 2100")
        batch.drop_column("birth_year_enc")
    for table, column in TEXT_COLUMNS:
        _rewrite(table, column, column, unseal)


def _checked_start() -> bytes:
    if context.is_offline_mode():
        raise RuntimeError("revision 2bdfe649c67d encrypts existing rows: it needs a live database, not --sql")
    return _data_key()


def _data_key() -> bytes:
    """The 32 raw bytes of ``OGK_DATA_KEY_FILE``; same rules as the server (mode 600 on POSIX)."""
    path = os.environ.get("OGK_DATA_KEY_FILE")
    if not path:
        raise RuntimeError("set OGK_DATA_KEY_FILE to the server's data key file (T-051) before migrating")
    try:
        with open(path, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(f"OGK_DATA_KEY_FILE is not a regular file: {path}")
            if os.name == "posix" and info.st_mode & 0o077:
                raise RuntimeError(f"OGK_DATA_KEY_FILE must be readable by its owner only (chmod 600): {path}")
            raw = file.read(KEY_LEN + 1)
    except OSError:
        raise RuntimeError(f"OGK_DATA_KEY_FILE cannot be read: {path}") from None
    if len(raw) != KEY_LEN:
        raise RuntimeError(f"OGK_DATA_KEY_FILE must hold exactly {KEY_LEN} raw bytes: {path}")
    return raw


def _aad(table: str, column: str, row_id: object) -> bytes:
    """``table:column:row_id`` with the UUID in its canonical form (lowercase, hyphens)."""
    return f"{table}:{column}:{row_id}".encode("ascii")


def _sealer(key: bytes) -> Transform:
    aead = AESGCM(key)

    def seal(table: str, column: str, row_id: object, plaintext: str) -> str:
        nonce = os.urandom(NONCE_LEN)
        sealed = aead.encrypt(nonce, plaintext.encode("utf-8"), _aad(table, column, row_id))
        return base64.b64encode(nonce + sealed).decode("ascii")

    return seal


def _unsealer(key: bytes) -> Transform:
    aead = AESGCM(key)

    def unseal(table: str, column: str, row_id: object, token: str) -> str:
        raw = base64.b64decode(token, validate=True)
        if len(raw) < NONCE_LEN + TAG_LEN:
            raise RuntimeError(f"{table}.{column} holds a value that is not AES-GCM: wrong database or key?")
        try:
            return aead.decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], _aad(table, column, row_id)).decode("utf-8")
        except InvalidTag:
            raise RuntimeError(f"{table}.{column} does not decrypt with OGK_DATA_KEY_FILE: wrong key?") from None

    return unseal


def _rewrite(table: str, source: str, target: str, transform: Transform, *, as_int: bool = False) -> None:
    """``target = transform(source)`` row by row, for every non-NULL ``source``.

    The AAD names the column the value is (or was) encrypted for: ``birth_year_enc`` both ways.
    """
    sealed_column = target if target.endswith("_enc") else source
    names = dict.fromkeys((source, target))  # one column when a value is rewritten in place
    columns = [sa.column(name, sa.Integer() if name == "birth_year" else sa.String()) for name in names]
    t = sa.table(table, sa.column("id", sa.Uuid()), *columns)
    bind = op.get_bind()
    rows = bind.execute(sa.select(t.c.id, t.c[source]).where(t.c[source].is_not(None))).all()
    for row_id, value in rows:
        new = transform(table, sealed_column, row_id, str(value))
        bind.execute(t.update().where(t.c.id == row_id).values({target: int(new) if as_int else new}))
