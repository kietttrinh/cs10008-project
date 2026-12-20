"""Encrypt the ``*_enc`` columns and the child's birth year with AES-256-GCM (F5, spec T-051).

Until T-051 the server wrote these columns in clear text (spec T-050 §8 R3). This revision seals
every non-NULL value as ``base64(nonce 12 B ‖ ciphertext ‖ tag 16 B)`` with AAD
``table:column:row_id`` and the server's data key (``OGK_DATA_KEY_FILE``), and replaces the
integer ``child.birth_year`` (and its CHECK) by the encrypted ``child.birth_year_enc``.

- The key is read and checked first (not the lookup key either), then **every** new value is
  computed in memory, and only then does anything change: a missing or wrong key, or one value
  that does not decrypt (downgrade), stops the revision with the database untouched. SQLite has
  no transactional DDL in Alembic, so this order is what keeps a failure clean.
- Every update must hit exactly its row, or the revision stops (a skipped row would stay clear).
- Database errors are re-raised without their parameters (they would hold the clear values).
- Offline mode (``--sql``) is refused: the rows must be read and the key is needed.
- The format is copied here on purpose (``migrations/env.py`` keeps revisions free of app imports,
  so a revision still runs after the app code moves on). ``test_migrations.py`` decrypts the
  result with the server's ``AesGcmFieldCipher``, so the two copies cannot drift apart.
- Copy the database file before upgrading; that copy is clear text, delete it once the upgrade
  is verified. The downgrade decrypts everything back (it needs the same key).

Revision ID: 2bdfe649c67d
Revises: c1aee2860fb3
Create Date: 2026-12-20 16:30:00

Owner: SV-Server · Task: T-051
"""

import base64
import hmac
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
Changes = list[tuple[object, object]]  # (row id, new value)


def upgrade() -> None:
    seal = _sealer(_checked_start())
    texts = [(t, c, _computed(t, c, c, seal)) for t, c in TEXT_COLUMNS]
    years = _computed("child", "birth_year", "birth_year_enc", seal)
    for table, column, changes in texts:  # nothing has changed before this line
        _write(table, column, changes)
    with op.batch_alter_table("child") as batch:
        batch.add_column(sa.Column("birth_year_enc", sa.String(length=64), nullable=True))
    _write("child", "birth_year_enc", years)
    with op.batch_alter_table("child") as batch:
        batch.alter_column("birth_year_enc", existing_type=sa.String(length=64), nullable=False)
        batch.drop_constraint(op.f(BIRTH_YEAR_CHECK), type_="check")
        batch.drop_column("birth_year")


def downgrade() -> None:
    unseal = _unsealer(_checked_start())
    texts = [(t, c, _computed(t, c, c, unseal)) for t, c in TEXT_COLUMNS]
    years = [(row_id, int(str(year))) for row_id, year in _computed("child", "birth_year_enc", "birth_year", unseal)]
    with op.batch_alter_table("child") as batch:  # nothing has changed before this line
        batch.add_column(sa.Column("birth_year", sa.Integer(), nullable=True))
    _write("child", "birth_year", years)
    with op.batch_alter_table("child") as batch:
        batch.alter_column("birth_year", existing_type=sa.Integer(), nullable=False)
        batch.create_check_constraint(op.f(BIRTH_YEAR_CHECK), "birth_year BETWEEN 2000 AND 2100")
        batch.drop_column("birth_year_enc")
    for table, column, changes in texts:
        _write(table, column, changes)


def _checked_start() -> bytes:
    if context.is_offline_mode():
        raise RuntimeError("revision 2bdfe649c67d encrypts existing rows: it needs a live database, not --sql")
    key = _read_key("OGK_DATA_KEY_FILE")
    lookup_path = os.environ.get("OGK_LOOKUP_KEY_FILE")
    if lookup_path and os.path.isfile(lookup_path):
        with open(lookup_path, "rb") as file:
            if hmac.compare_digest(file.read(KEY_LEN + 1), key):
                raise RuntimeError("OGK_DATA_KEY_FILE holds the lookup key: use the server's data key")
    return key


def _read_key(variable: str) -> bytes:
    """The 32 raw bytes of the key file in ``variable``; same rules as the server (mode 600 on POSIX)."""
    path = os.environ.get(variable)
    if not path:
        raise RuntimeError(f"set {variable} to the server's data key file (T-051) before migrating")
    try:
        with open(path, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(f"{variable} is not a regular file: {path}")
            if os.name == "posix" and info.st_mode & 0o077:
                raise RuntimeError(f"{variable} must be readable by its owner only (chmod 600): {path}")
            raw = file.read(KEY_LEN + 1)
    except OSError:
        raise RuntimeError(f"{variable} cannot be read: {path}") from None
    if len(raw) != KEY_LEN:
        raise RuntimeError(f"{variable} must hold exactly {KEY_LEN} raw bytes: {path}")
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
        failed = f"{table}.{column} does not decrypt with OGK_DATA_KEY_FILE: wrong key or a changed value"
        try:
            raw = base64.b64decode(token, validate=True)
            return aead.decrypt(raw[:NONCE_LEN], raw[NONCE_LEN:], _aad(table, column, row_id)).decode("utf-8")
        except (ValueError, InvalidTag):  # binascii.Error, short token, bad UTF-8
            raise RuntimeError(failed) from None

    return unseal


def _computed(table: str, source: str, target: str, transform: Transform) -> Changes:
    """``(row id, transform(source))`` for every non-NULL ``source``; reads only, writes nothing.

    The AAD names the column the value is (or was) encrypted for: ``birth_year_enc`` both ways.
    """
    sealed_column = target if target.endswith("_enc") else source
    t = _table(table, source)
    rows = op.get_bind().execute(sa.select(t.c.id, t.c[source]).where(t.c[source].is_not(None))).all()
    return [(row_id, transform(table, sealed_column, row_id, str(value))) for row_id, value in rows]


def _write(table: str, target: str, changes: Changes) -> None:
    """Store each new value; every update must hit exactly its row, errors carry no values."""
    t = _table(table, target)
    bind = op.get_bind()
    for row_id, value in changes:
        try:
            updated = bind.execute(t.update().where(t.c.id == row_id).values({target: value})).rowcount
        except sa.exc.DBAPIError:
            raise RuntimeError(f"{table}.{target}: update failed") from None
        if updated != 1:
            raise RuntimeError(f"{table}.{target}: a row was not updated (id stored outside the ORM?)")


def _table(table: str, name: str) -> sa.TableClause:
    value_type = sa.Integer() if name == "birth_year" else sa.String()
    return sa.table(table, sa.column("id", sa.Uuid()), sa.column(name, value_type))
