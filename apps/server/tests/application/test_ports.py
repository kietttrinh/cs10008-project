"""Actor: who performs an action. Its shape is checked once, at construction (04 §5.5).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import dataclasses
import uuid

import pytest
from ogk_server.application.ports import Actor

ID = uuid.UUID("0192f0c4-0000-7000-8000-000000000001")


def test_actor_constructors_fill_the_right_fields() -> None:
    assert Actor.parent(ID) == Actor(role="parent", id=ID)
    assert Actor.admin(ID) == Actor(role="admin", id=ID)
    assert Actor.child_view(ID) == Actor(role="child-view", child_id=ID)
    assert Actor.system() == Actor(role="system")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"role": "parent"},  # a parent without an account id could match every child
        {"role": "admin"},
        {"role": "child-view"},  # a child view that does not say which child
        {"role": "parent", "id": ID, "child_id": ID},
        {"role": "system", "id": ID},  # system acts on its own, never "as" an account
        {"role": "child-view", "id": ID, "child_id": ID},
    ],
)
def test_actor_refuses_an_incoherent_shape(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="actor"):
        Actor(**kwargs)  # type: ignore[arg-type]


def test_actor_is_immutable() -> None:
    """An actor is decided by authentication; nothing downstream may widen it."""
    actor = Actor.parent(ID)
    with pytest.raises(dataclasses.FrozenInstanceError):
        actor.role = "admin"  # type: ignore[misc]
