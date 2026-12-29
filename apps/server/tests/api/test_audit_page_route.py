"""``GET /children/{cid}/audit``: the parent's audit page on the real app (F4.4, spec T-123 §2 C).

Session, ownership, ``no-store``, escaping of the child's name and the nav are checked for every section
in ``test_dashboard_pages.py``; here: the rows, the paging and what the page must not do.

Owner: SV-Server · Task: T-123
"""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.ports import Actor
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.web.nav import safe_page_after_login
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import AddPolicy, AddSibling, Family, Seed

    from .conftest import Call, OpenSession, ParentLogin


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


def _path(child_id: uuid.UUID, query: str = "") -> str:
    return f"/children/{child_id}/audit{query}"


def _cookie(login: ParentLogin) -> dict[str, str]:
    return login.headers(csrf=None, origin=None)


async def _write(
    db: Database, clock: FixedClock, family: Family, action: str, new: dict[str, Any], count: int = 1
) -> None:
    async with db.sessions() as session, session.begin():
        repo = SqlAuditRepo(session, clock)
        for _ in range(count):
            await repo.append(
                Actor.parent(family.parent_id), "203.0.113.7", action, f"child:{family.child_id}", None, new
            )


def _seqs(html: str) -> list[int]:
    return [int(seq) for seq in re.findall(r'data-audit-seq="(\d+)"', html)]


async def test_f4_4_audit_page_shows_words_and_the_childs_local_time(
    call: Call, db: Database, clock: FixedClock, family: Family, login: ParentLogin, add_policy: AddPolicy
) -> None:
    await add_policy(family.child_id, 1, body=default_policy_body(family.child_id))  # Asia/Ho_Chi_Minh
    await _write(db, clock, family, "command.issued", {"kind": "add_minutes", "minutes": 15})
    html = (await call("GET", _path(family.child_id, "?lang=en"), headers=_cookie(login))).text
    assert "15 min" in html
    assert "203.0.113.7" in html  # the parent sees the address (PRIVACY §4)
    assert "command.issued" not in html and "add_minutes" not in html
    vi = (await call("GET", _path(family.child_id, "?lang=vi"), headers=_cookie(login))).text
    assert "16:15" in vi and "09:15" not in vi  # stored 09:15 UTC, shown in the child's time zone


async def test_f4_4_audit_page_of_a_new_child_is_empty(call: Call, family: Family, login: ParentLogin) -> None:
    html = (await call("GET", _path(family.child_id, "?lang=en"), headers=_cookie(login))).text
    assert "No audit entries" in html
    assert _seqs(html) == []


async def test_f4_4_audit_page_opens_older_rows(
    call: Call, db: Database, clock: FixedClock, family: Family, login: ParentLogin
) -> None:
    """51 rows: 50 on the first page, whose link leads to the last one."""
    await _write(db, clock, family, "policy.quota_updated", {"quota_weekday_min": 60}, count=51)
    first = (await call("GET", _path(family.child_id), headers=_cookie(login))).text
    assert _seqs(first) == list(range(51, 1, -1))
    link = re.search(r'href="(\?before_seq=\d+)"', first)
    assert link is not None
    last = (await call("GET", _path(family.child_id, link.group(1)), headers=_cookie(login))).text
    assert _seqs(last) == [1]
    assert "before_seq=" not in re.sub(r"<form.*?</form>", "", last, flags=re.DOTALL)  # no older page to open


@pytest.mark.parametrize("bad", ["0", "-3", "x", "", str(2**63)])
async def test_f4_4_audit_page_with_a_bad_cursor_is_404(
    call: Call, family: Family, login: ParentLogin, bad: str
) -> None:
    page = await call("GET", _path(family.child_id, f"?before_seq={bad}"), headers=_cookie(login))
    assert page.status_code == 404
    assert page.headers["content-type"].startswith("text/html")


async def test_f4_4_audit_page_never_shows_another_family(
    call: Call, db: Database, clock: FixedClock, seed: Seed, family: Family, login: ParentLogin
) -> None:
    other = await seed()
    await _write(db, clock, other, "policy.app_blocked", {"name": "other.exe"})
    await _write(db, clock, family, "policy.app_blocked", {"name": "mine.exe"})
    html = (await call("GET", _path(family.child_id), headers=_cookie(login))).text
    assert "mine.exe" in html and "other.exe" not in html
    assert (await call("GET", _path(other.child_id), headers=_cookie(login))).status_code == 404


async def test_f4_4_audit_page_escapes_stored_names_and_writes_nothing(
    call: Call, db: Database, clock: FixedClock, family: Family, login: ParentLogin
) -> None:
    await _write(db, clock, family, "policy.app_blocked", {"name": "<script>x</script>.exe"})
    html = (await call("GET", _path(family.child_id), headers=_cookie(login))).text
    assert "<script>x" not in html and "&lt;script&gt;x&lt;/script&gt;.exe" in html
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(AuditLog)) == 1


async def test_f4_4_menu_links_to_the_audit_page_of_the_child(
    call: Call, family: Family, add_sibling: AddSibling, login: ParentLogin
) -> None:
    sibling = await add_sibling(family)
    today = (await call("GET", f"/children/{family.child_id}/today", headers=_cookie(login))).text
    assert f'class="nav-link" href="{_path(family.child_id)}"' in today
    audit = (await call("GET", _path(family.child_id), headers=_cookie(login))).text
    assert f'href="{_path(family.child_id)}" aria-current="page"' in audit
    assert f'href="{_path(sibling)}"' in audit  # another child keeps the section
    demo = (await call("GET", "/web/demo/today")).text
    assert "/audit" not in demo


def test_f5_login_next_accepts_the_audit_page() -> None:
    good = _path(uuid.uuid4(), "?before_seq=8")
    assert safe_page_after_login(good) == good
    refused = (
        f"{_path(uuid.uuid4())}/x",
        f"{_path(uuid.uuid4())}\n",
        f"//evil.example{good}",
        f"/%2f/evil.example{good}",
        f"https://evil.example{good}",
    )
    assert [safe_page_after_login(raw) for raw in refused] == ["/"] * len(refused)
