"""Child picker with the number of waiting requests, and its refresh route (spec T-127 A).

Owner: SV-UI · Task: T-127
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.db import Database
from ogk_server.infra.models import ChildRequest

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed

    from .conftest import Call, OpenSession, ParentLogin


def _cookie(login: ParentLogin) -> dict[str, str]:
    return login.headers(csrf=None, origin=None)


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


@pytest.fixture
async def asking(db: Database, family: Family, add_sibling: AddSibling) -> uuid.UUID:
    """A sibling with one ``more_time`` request waiting."""
    sibling = await add_sibling(family)
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=uuid.uuid4(), child_id=sibling, device_id=family.device_id, kind="more_time", minutes=15,
                reason="homework", created_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
            )
        )  # fmt: skip
    return sibling


@pytest.mark.parametrize("section", ["today", "week", "schedule", "rules", "audit"])
async def test_nt3_every_child_page_shows_who_is_waiting(
    call: Call, family: Family, login: ParentLogin, asking: uuid.UUID, section: str
) -> None:
    page = await call("GET", f"/children/{family.child_id}/{section}?lang=en", headers=_cookie(login))
    picker = page.text[page.text.index("data-child-picker") :]
    badges = re.findall(r'data-pending="(\w+|[0-9a-f-]{36})"[^>]*>\s*<span aria-hidden="true">(\d+)</span>', picker)
    assert badges == [("total", "1"), (str(asking), "1")]
    assert "1 request waiting" in picker
    assert f'data-picker-url="/children/{family.child_id}/picker?section={section}"' in page.text


async def test_nt3_no_badge_without_requests(call: Call, family: Family, login: ParentLogin) -> None:
    page = await call("GET", f"/children/{family.child_id}/today", headers=_cookie(login))
    assert "data-child-picker" in page.text
    assert "data-pending=" not in page.text


async def test_nt3_picker_route_returns_the_partial_and_keeps_the_section(
    call: Call, family: Family, login: ParentLogin, asking: uuid.UUID
) -> None:
    answer = await call("GET", f"/children/{family.child_id}/picker?section=rules&lang=vi", headers=_cookie(login))
    assert answer.status_code == 200
    assert answer.headers["cache-control"] == "no-store"
    assert "<html" not in answer.text
    assert f'href="/children/{asking}/rules"' in answer.text
    assert "1 yêu cầu đang chờ" in answer.text


async def test_f5_picker_route_refuses_foreign_unknown_and_malformed(
    call: Call, seed: Seed, login: ParentLogin
) -> None:
    other = await seed()
    for child in (other.child_id, uuid.uuid4(), "not-an-id"):
        answer = await call("GET", f"/children/{child}/picker?section=today", headers=_cookie(login))
        assert answer.status_code == 404
    bad = await call("GET", f"/children/{other.child_id}/picker?section=nope", headers=_cookie(login))
    assert bad.status_code == 404


async def test_f5_picker_route_needs_a_session(call: Call, family: Family) -> None:
    answer = await call("GET", f"/children/{family.child_id}/picker?section=today")
    assert answer.status_code == 303
