"""Actor: who performs an action. Its shape is checked once, at construction (04 §5.5).

Owner: SV-Server · Task: T-011, T-020, T-050
"""

from __future__ import annotations

import dataclasses
import uuid
from datetime import UTC, datetime

import pytest
from ogk_server.application.ports import Actor, ParentRecord, SessionRecord, UnitOfWork

ID = uuid.UUID("0192f0c4-0000-7000-8000-000000000001")


def test_actor_constructors_fill_the_right_fields() -> None:
    assert Actor.parent(ID) == Actor(role="parent", id=ID)
    assert Actor.child_view(ID) == Actor(role="child-view", child_id=ID)
    assert Actor.system() == Actor(role="system")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"role": "parent"},  # a parent without an account id could match every child
        {"role": "child-view"},  # a child view that does not say which child
        {"role": "parent", "id": ID, "child_id": ID},
        {"role": "system", "id": ID},  # system acts on its own, never "as" an account
        {"role": "child-view", "id": ID, "child_id": ID},
    ],
)
def test_actor_refuses_an_incoherent_shape(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="actor"):
        Actor(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("kwargs", [{"role": "admin", "id": ID}, {"role": "admin"}, {"role": "root"}])
def test_no_admin_actor(kwargs: dict[str, object]) -> None:
    """06 S15: there is no admin account (spec T-085 §3.10 item 2); such an actor cannot be built."""
    assert not hasattr(Actor, "admin")
    with pytest.raises(ValueError, match="actor role"):
        Actor(**kwargs)  # type: ignore[arg-type]


def test_actor_is_immutable() -> None:
    """An actor is decided by authentication; nothing downstream may widen it."""
    actor = Actor.parent(ID)
    with pytest.raises(dataclasses.FrozenInstanceError):
        actor.role = "system"  # type: ignore[misc]


def test_f1_1_actor_display_only_for_parents() -> None:
    """The display name is "who set the rule" (NT4): only a parent has one."""
    assert Actor.parent(ID, display="Mẹ").display == "Mẹ"
    assert Actor.parent(ID).display is None
    for role_kwargs in ({"role": "system"}, {"role": "child-view", "child_id": ID}):
        with pytest.raises(ValueError, match="actor"):
            Actor(display="Mẹ", **role_kwargs)  # type: ignore[arg-type]


def test_records_never_show_secrets_in_repr() -> None:
    """A record logged or printed by mistake must not leak a password hash or a CSRF secret."""
    parent = ParentRecord(ID, "parent", "vi", "Mẹ", "$argon2id$secret-hash", False, 0, None)
    session = SessionRecord("a" * 64, ID, datetime(2026, 12, 17, tzinfo=UTC), "csrf-secret-value")
    assert "secret-hash" not in repr(parent)
    assert "csrf-secret-value" not in repr(session)


def test_unit_of_work_port_lists_the_t050_repositories() -> None:
    assert {"parents", "sessions"} <= set(UnitOfWork.__annotations__)


def test_unit_of_work_port_lists_the_t041_repositories() -> None:
    assert {"rollups", "reports"} <= set(UnitOfWork.__annotations__)
