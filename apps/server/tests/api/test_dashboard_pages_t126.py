"""Pages behind a real session: deletion dialog, export links, nav on ``/documentation`` (spec T-126).

Owner: SV-UI · Task: T-126
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.db import Database
from ogk_server.infra.models import Child, Parent
from sqlalchemy import delete, update

if TYPE_CHECKING:
    from conftest import AddSibling, Family

    from .conftest import Call, OpenSession, ParentLogin

DOCS = "/documentation"


def _cookie(login: ParentLogin) -> dict[str, str]:
    return login.headers(csrf=None, origin=None)


def _csrf_meta(html: str) -> str:
    found = re.search(r'<meta name="csrf-token" content="([^"]*)">', html)
    assert found is not None
    return found.group(1)


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


# ---------- /security ----------
@pytest.mark.parametrize("two_step", [False, True])
async def test_f5_delete_dialog_asks_for_a_code_only_with_two_step(
    call: Call, login: ParentLogin, db: Database, app: object, two_step: bool
) -> None:
    if two_step:
        async with db.sessions() as session, session.begin():
            now = app.state.clock.wall()  # type: ignore[attr-defined]
            await session.execute(update(Parent).values(totp_secret_enc="x", totp_enabled_at=now))
    page = await call("GET", "/security", headers=_cookie(login))
    assert page.status_code == 200
    assert 'data-url-delete="/api/v1/auth/delete-account"' in page.text
    assert "/web/static/delete_account.js" in page.text
    field = re.search(r"<div[^>]*data-del-code-field[^>]*>", page.text)
    assert field is not None
    assert ("hidden" in field.group(0)) is not two_step


# ---------- /children ----------
async def test_f3_4_each_card_links_to_its_own_export(
    call: Call, family: Family, login: ParentLogin, add_sibling: AddSibling
) -> None:
    sibling = await add_sibling(family)
    html = (await call("GET", "/children", headers=_cookie(login))).text
    cards = re.findall(r'<article[^>]*data-child-id="([^"]+)".*?</article>', html, re.S)
    links = re.findall(r'href="/api/v1/children/([^/"]+)/export"', html)
    assert set(cards) == {str(family.child_id), str(sibling)}
    assert links == cards
    first = await call("GET", f"/api/v1/children/{links[0]}/export", headers=_cookie(login))
    assert first.status_code == 200
    assert first.headers["content-disposition"].startswith('attachment; filename="ogk-export-')


async def test_f3_4_no_export_link_without_a_child(call: Call, login: ParentLogin, db: Database) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(delete(Child))
    assert "/export" not in (await call("GET", "/children", headers=_cookie(login))).text


# ---------- /documentation ----------
async def test_f6_1_documentation_signed_in_keeps_the_nav(call: Call, family: Family, login: ParentLogin) -> None:
    page = await call("GET", DOCS, headers=_cookie(login))
    assert page.status_code == 200
    for target in (
        f"/children/{family.child_id}/today",
        f"/children/{family.child_id}/rules",
        "/children",
        "/security",
    ):
        assert f'href="{target}"' in page.text
    assert re.search(r'href="/documentation" aria-current="page"', page.text)
    assert "data-logout" in page.text
    assert "data-lang-form" in page.text
    assert 'href="/documentation?lang=' not in page.text  # the header switch replaces the page's own


async def test_f6_1_documentation_signed_in_is_not_stored(call: Call, login: ParentLogin) -> None:
    page = await call("GET", DOCS, headers=_cookie(login))
    assert page.headers["cache-control"] == "no-store"
    assert _csrf_meta(page.text) != ""


async def test_f6_1_documentation_without_a_child(call: Call, login: ParentLogin, db: Database) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(delete(Child))
    page = await call("GET", DOCS, headers=_cookie(login))
    assert page.status_code == 200
    assert 'href="/children"' in page.text
    assert "/schedule" not in page.text


async def test_f6_1_documentation_stays_public(call: Call, family: Family, open_session: OpenSession) -> None:
    expired = await open_session(family.parent_id, lifetime=timedelta(seconds=-1))
    for headers in ({}, _cookie(expired)):
        page = await call("GET", DOCS, headers=headers)
        assert page.status_code == 200
        assert _csrf_meta(page.text) == ""
        assert 'class="nav-links"' not in page.text
        assert "data-logout" not in page.text
        assert 'href="/login"' in page.text


async def test_f6_2_documentation_lang_query_still_wins(call: Call, login: ParentLogin) -> None:
    page = await call("GET", f"{DOCS}?lang=en", headers=_cookie(login))
    assert '<html lang="en">' in page.text
    assert "ogk_lang=en" in page.headers["set-cookie"]
