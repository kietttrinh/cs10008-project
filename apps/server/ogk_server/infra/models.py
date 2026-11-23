"""SQLAlchemy models following the ERD in docs/02 §5 (CHECK, UNIQUE, CASCADE, indexes).

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import uuid
from datetime import datetime
from sqlalchemy import (CheckConstraint, DateTime, ForeignKey, Index, 
                        Integer, MetaData, String, UniqueConstraint, Uuid)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_N_name)s",
        "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s",
    })

class Parent(Base):
    __tablename__ = "parent"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key= True, default= uuid.uuid4)
    locale: Mapped[str] = mapped_column(
        String(2), nullable=False, default="vi", server_default="vi"
    )
    email_enc: Mapped[str] = mapped_column(String(400), nullable=False)
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    pw_hash: Mapped[str] = mapped_column(String(225), nullable=False)
    totp_secret_enc: Mapped[str | None] = mapped_column(String(128))
    failed_logins: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    role: Mapped[str] = mapped_column(
        String(10), nullable=False, default="parent", server_default="parent")
    __table_args__ = (
        CheckConstraint("locale IN ('vi', 'en')", name="locale"),
        CheckConstraint("failed_logins >= 0", name="failed_login_nonneg"),
        CheckConstraint("length(email_hash) = 64", name="email_hash_len"),
        CheckConstraint("role IN ('parent','admin')", name="role"),
    )

class Child(Base):
    __tablename__ = "child"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )
    display_name_enc: Mapped[str] = mapped_column(String(400), nullable=False)
    birth_year: Mapped[int] = mapped_column(Integer, nullable=False)
    age_preset: Mapped[str] = mapped_column(
        String(10), nullable=False, default="6-11", server_default="6-11"
    )

    __table_args__ = (
        CheckConstraint("birth_year BETWEEN 2000 AND 2100", name="birth_year_range"),
        CheckConstraint("age_preset IN ('6-11','12-15','custom')", name="age_preset"),
    )