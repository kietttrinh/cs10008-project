"""The real dashboard pages: session, ownership, no demo links, content from the database (spec T-104 §2).

Owner: SV-Server · Task: T-104, T-123
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from ogk_core.domain.schedule import Schedule
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.ports import EncryptedColumn
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Child, ChildRequest, DailyRollup, Parent
from ogk_server.web.nav import safe_page_after_login
from sqlalchemy import delete, func, select, update

if TYPE_CHECKING:
    from conftest import AddPolicy, AddSibling, Family, Seed

    from .conftest import Call, OpenSession, ParentLogin

SECTIONS = ("today", "week", "schedule", "rules", "audit")


def _cookie(login: ParentLogin) -> dict[str, str]:
    return login.headers(csrf=None, origin=None)


def _path(child_id: uuid.UUID, section: str) -> str:
    return f"/children/{child_id}/{section}"


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


# ---------- access ----------
@pytest.mark.parametrize("section", SECTIONS)
async def test_f5_page_without_session_redirects_to_login_with_next(call: Call, family: Family, section: str) -> None:
    page = await call("GET", _path(family.child_id, section))
    assert page.status_code == 303
    where = urlsplit(page.headers["location"])
    assert where.path == "/login"
    assert parse_qs(where.query) == {"next": [_path(family.child_id, section)]}
    assert page.headers["cache-control"] == "no-store"
    login_page = await call("GET", page.headers["location"])
    assert f'data-next-url="{_path(family.child_id, section)}"' in login_page.text


async def test_f5_page_with_expired_session_redirects(call: Call, family: Family, open_session: OpenSession) -> None:
    old = await open_session(family.parent_id, lifetime=timedelta(seconds=-1))
    assert (await call("GET", "/", headers=_cookie(old))).headers["location"] == "/login"


def test_f5_login_next_refuses_other_targets() -> None:
    good = f"/children/{uuid.uuid4()}/today?day=2026-12-01"
    assert safe_page_after_login(good) == good
    refused = (
        None, "", "https://evil.example/", "//evil.example", "/\\evil.example", "/api/v1/auth/session",
        "/web/demo/today", "/children/../login", f"/children/{uuid.uuid4()}/requests-panel",
        f"/children/{uuid.uuid4()}/today/../../x",
    )  # fmt: skip
    assert [safe_page_after_login(raw) for raw in refused] == ["/"] * len(refused)


@pytest.mark.parametrize("section", SECTIONS)
async def test_f5_page_of_foreign_child_is_404(
    call: Call, seed: Seed, family: Family, login: ParentLogin, section: str
) -> None:
    other = await seed()
    answers: list[httpx.Response] = [
        await call("GET", f"/children/{child}/{section}", headers=_cookie(login))
        for child in (other.child_id, uuid.uuid4(), "not-an-id")
    ]
    assert [a.status_code for a in answers] == [404] * 3
    assert len({a.text for a in answers}) == 1  # nothing tells them apart
    assert answers[0].headers["content-type"].startswith("text/html")
    assert answers[0].headers["cache-control"] == "no-store"


async def test_f5_page_rate_limit_is_a_page(call: Call, family: Family, login: ParentLogin) -> None:
    for _ in range(60):
        await call("GET", "/", headers=_cookie(login))
    page = await call("GET", "/", headers=_cookie(login))
    assert page.status_code == 429
    assert int(page.headers["retry-after"]) >= 1
    assert page.headers["content-type"].startswith("text/html")


# ---------- shell ----------
async def test_f3_2_home_opens_first_child(
    call: Call, family: Family, add_sibling: AddSibling, login: ParentLogin
) -> None:
    await add_sibling(family)  # "sib" sorts after "enc"
    page = await call("GET", "/", headers=_cookie(login))
    assert (page.status_code, page.headers["location"]) == (303, _path(family.child_id, "today"))


async def test_f3_2_home_without_child_shows_empty_state(
    call: Call, db: Database, family: Family, login: ParentLogin
) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(delete(Child).where(Child.id == family.child_id))
    home = await call("GET", "/", headers=_cookie(login))
    assert (home.status_code, home.headers["location"], home.headers["cache-control"]) == (303, "/children", "no-store")
    page = await call("GET", home.headers["location"], headers=_cookie(login))
    assert page.status_code == 200
    assert "Chưa có hồ sơ trẻ nào." in page.text
    assert "data-logout" in page.text


async def test_f3_2_layout_lists_only_own_children(
    call: Call, seed: Seed, family: Family, add_sibling: AddSibling, login: ParentLogin
) -> None:
    sibling, other = await add_sibling(family), await seed()
    html = (await call("GET", _path(family.child_id, "rules"), headers=_cookie(login))).text
    assert f'href="{_path(sibling, "rules")}"' in html  # another child keeps the section
    assert str(other.child_id) not in html


@pytest.mark.parametrize("section", SECTIONS)
async def test_f3_2_real_pages_contain_no_demo_url(
    call: Call, family: Family, login: ParentLogin, section: str
) -> None:
    page = await call("GET", _path(family.child_id, section), headers=_cookie(login))
    assert page.status_code == 200
    assert "/web/demo" not in page.text
    assert 'aria-current="page"' in page.text


@pytest.mark.parametrize("section", SECTIONS)
async def test_f5_pages_are_no_store(call: Call, family: Family, login: ParentLogin, section: str) -> None:
    page = await call("GET", _path(family.child_id, section), headers=_cookie(login))
    assert page.headers["cache-control"] == "no-store"
    assert {"Accept-Language", "Cookie"} <= {token.strip() for token in page.headers["vary"].split(",")}


async def test_f5_csrf_token_only_in_page(call: Call, family: Family, login: ParentLogin) -> None:
    page = await call("GET", _path(family.child_id, "schedule"), headers=_cookie(login))
    assert f'<meta name="csrf-token" content="{login.csrf}">' in page.text
    assert not re.search(rf'(href|src|action)="[^"]*{re.escape(login.csrf)}', page.text)
    assert login.sid not in page.text


async def test_f3_2_real_pages_escape_names(
    call: Call, db: Database, field_cipher: AesGcmFieldCipher, family: Family, login: ParentLogin
) -> None:
    hostile = "<script>x</script>"
    name = field_cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, family.child_id, hostile)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Child).where(Child.id == family.child_id).values(display_name_enc=name))
    for section in SECTIONS:
        html = (await call("GET", _path(family.child_id, section), headers=_cookie(login))).text
        assert hostile not in html, section
        assert "&lt;script&gt;" in html, section


# ---------- schedule and rules ----------
async def test_f1_1_schedule_page_shows_saved_policy(call: Call, family: Family, login: ParentLogin) -> None:
    """What the page's script sends is what the next load shows, version included."""
    grid = Schedule.all_open().to_b64()
    body = {
        "base_version": 0,
        "quota_min": {"weekday": 3, "weekend": 45},
        "schedule": {"weekday": grid, "weekend": grid},
    }
    url = f"/api/v1/children/{family.child_id}/policy"
    first = await call("PUT", url, headers=login.headers(), json=body)
    assert first.json() == {"version": 1, "changed": True}
    html = (await call("GET", _path(family.child_id, "schedule"), headers=_cookie(login))).text
    assert 'data-api-mode="1"' in html
    assert 'data-policy-version="1"' in html
    assert re.search(r'name="quota_weekday_min"[^>]*value="3"', html)
    assert re.search(r'name="quota_weekend_min"[^>]*value="45"', html)
    assert "hx-post" not in html
    assert f'href="{_path(family.child_id, "rules")}"' in html


async def test_f2_4_rules_page_uses_api_mode(
    call: Call, family: Family, login: ParentLogin, add_policy: AddPolicy
) -> None:
    body = default_policy_body(family.child_id)
    body["domains"] = [{"suffix": "chat.example", "category": "social", "verdict": "block"}]
    await add_policy(family.child_id, 4, body=body)
    html = (await call("GET", _path(family.child_id, "rules"), headers=_cookie(login))).text
    assert 'data-api-mode="1"' in html
    assert 'data-policy-version="4"' in html
    assert f'data-child-id="{family.child_id}"' in html
    assert "chat.example" in html


# ---------- today and week (the test clock is 2026-11-29 16:15 in Ho Chi Minh City, a Sunday) ----------
async def _used(db: Database, child_id: uuid.UUID, day: date, minutes: int) -> None:
    row = DailyRollup(child_id=child_id, day=day, type="app_stop", subject="game.exe", total_sec=minutes * 60, count=1)
    async with db.sessions() as session, session.begin():
        session.add(row)


async def test_f3_2_today_page_day_param(call: Call, db: Database, family: Family, login: ParentLogin) -> None:
    await _used(db, family.child_id, date(2026, 11, 29), 42)
    await _used(db, family.child_id, date(2026, 11, 27), 17)
    url = _path(family.child_id, "today")
    now = (await call("GET", f"{url}?lang=en", headers=_cookie(login))).text
    assert "42 min" in now
    assert "17 min" not in now
    assert "data-device-actions" in now
    assert 'role="progressbar"' in now
    past = (await call("GET", f"{url}?day=2026-11-27&lang=en", headers=_cookie(login))).text
    assert "17 min" in past
    assert "Fri 27/11" in past
    assert "data-device-actions" not in past  # quota, PCs and commands describe now, not that day
    assert 'role="progressbar"' not in past
    assert 'id="requests-panel"' in past
    assert f'href="{url}?day=2026-11-29"' in past


async def test_f3_2_week_page_shows_chosen_week(call: Call, db: Database, family: Family, login: ParentLogin) -> None:
    await _used(db, family.child_id, date(2026, 11, 23), 30)
    url = _path(family.child_id, "week")
    past = (await call("GET", f"{url}?week=2026-11-25&lang=en", headers=_cookie(login))).text
    assert "30 min" in past
    assert f'href="{url}?week=2026-11-22"' in past
    assert "No data" in (await call("GET", f"{url}?lang=en", headers=_cookie(login))).text


async def test_f4_2_today_page_has_command_buttons(call: Call, family: Family, login: ParentLogin) -> None:
    html = (await call("GET", f"{_path(family.child_id, 'today')}?lang=en", headers=_cookie(login))).text
    assert f'data-device-id="{family.device_id}"' in html
    assert re.findall(r'data-command="(\w+)"', html) == ["lock", "unlock", "add_minutes"]


# ---------- requests (NT3) ----------
async def test_nt3_requests_panel_lists_pending(call: Call, db: Database, family: Family, login: ParentLogin) -> None:
    eid, url = uuid.uuid4(), _path(family.child_id, "requests-panel")
    assert 'data-request-ids=""' in (await call("GET", url, headers=_cookie(login))).text
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid, child_id=family.child_id, device_id=family.device_id, kind="more_time", minutes=15,
                reason="homework", created_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
            )
        )  # fmt: skip
    panel = await call("GET", f"{url}?lang=en", headers=_cookie(login))
    assert f'data-request-ids="{eid}"' in panel.text
    assert "Asking for 15 extra min" in panel.text
    assert "<html" not in panel.text
    today = await call("GET", f"{_path(family.child_id, 'today')}?lang=vi", headers=_cookie(login))
    vi_panel = await call("GET", f"{url}?lang=vi", headers=_cookie(login))
    for html in (today.text, vi_panel.text):  # stored 09:00 UTC, shown in the child's time zone
        assert "16:00" in html
        assert "09:00" not in html
    decided = await call(
        "POST", f"/api/v1/children/{family.child_id}/requests/{eid}/decision",
        headers=login.headers(), json={"decision": "approved"},
    )  # fmt: skip
    assert decided.status_code == 200
    assert 'data-request-ids=""' in (await call("GET", url, headers=_cookie(login))).text


async def test_f5_requests_panel_of_foreign_child_is_404(call: Call, seed: Seed, login: ParentLogin) -> None:
    other = await seed()
    assert (await call("GET", _path(other.child_id, "requests-panel"), headers=_cookie(login))).status_code == 404


# ---------- language (F6.2, F6.3) ----------
async def test_f6_2_locale_saved_for_logged_in_parent(
    call: Call, db: Database, family: Family, login: ParentLogin
) -> None:
    target = f"{_path(family.child_id, 'today')}?day=2026-11-27"
    switched = await call("POST", "/web/prefs/locale", headers=login.headers(), data={"locale": "en", "next": target})
    assert (switched.status_code, switched.headers["location"]) == (303, target)
    assert "ogk_lang=en" in switched.headers["set-cookie"]
    async with db.read_sessions() as session:
        assert await session.scalar(select(Parent.locale).where(Parent.id == family.parent_id)) == "en"
        assert await session.scalar(select(func.count()).select_from(AuditLog)) == 0  # D7: a display preference


async def test_f6_3_page_uses_parent_locale(call: Call, family: Family, login: ParentLogin) -> None:
    """Another browser of the same parent, with its own cookie and Accept-Language, shows the account's language."""
    await call("POST", "/web/prefs/locale", headers=login.headers(), data={"locale": "en"})
    other = {"Cookie": f"{_cookie(login)['Cookie']}; ogk_lang=vi", "Accept-Language": "vi"}
    page = await call("GET", _path(family.child_id, "schedule"), headers=other)
    assert page.headers["content-language"] == "en"


async def test_f6_2_locale_with_session_requires_session_csrf(
    call: Call, db: Database, family: Family, login: ParentLogin
) -> None:
    body = {"locale": "en"}
    for headers in (
        login.headers(csrf=None),
        login.headers(csrf="wrong"),
        login.headers(origin="https://evil.example"),
    ):
        assert (await call("POST", "/web/prefs/locale", headers=headers, data=body)).status_code == 403
    form_post = login.headers(csrf=None)  # the fallback without fetch sends the token as a form field
    ok = await call("POST", "/web/prefs/locale", headers=form_post, data={**body, "csrf_token": login.csrf})
    assert ok.status_code == 303


async def test_f6_2_locale_is_rate_limited_per_ip(call: Call) -> None:
    """A made-up session cookie costs a database read, so the per-IP bucket is taken first (04 §5.2, S2)."""
    junk = {"Cookie": "__Host-ogk_sid=made-up"}
    for _ in range(300):
        assert (await call("POST", "/web/prefs/locale", headers=junk, data={"locale": "en"})).status_code == 403
    limited = await call("POST", "/web/prefs/locale", headers=junk, data={"locale": "en"})
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1


async def test_f5_login_with_live_session_opens_the_page(call: Call, family: Family, login: ParentLogin) -> None:
    target = _path(family.child_id, "week")
    page = await call("GET", "/login", headers=_cookie(login), params={"next": target})
    assert (page.status_code, page.headers["location"]) == (303, target)
    outside = await call("GET", "/login", headers=_cookie(login), params={"next": "https://evil.example/"})
    assert outside.headers["location"] == "/"


async def test_nt5_command_dialogs_name_the_pc_and_promise_no_log(
    call: Call, family: Family, login: ParentLogin
) -> None:
    """The child cannot read commands in a log yet (T-108), so the dialog only says what the PC shows."""
    html = (await call("GET", f"{_path(family.child_id, 'today')}?lang=en", headers=_cookie(login))).text
    dialogs = re.findall(r'data-confirm="([^"]*)"', html)
    assert len(dialogs) == 3
    assert all("Your child will notice this on their PC." in text and "in the log" not in text for text in dialogs)
