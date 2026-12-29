"""``GET /children`` on the real app: session, ownership, and the life of a pairing (spec T-095 §2).

Owner: SV-Server · Task: T-095, T-123
"""

from __future__ import annotations

import asyncio
import base64
import re
import uuid
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest
from ogk_server.infra import repositories
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, DeviceRemoval
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from conftest import AddSibling, Family, Seed
    from fastapi import FastAPI

    from .conftest import Call, OpenSession, ParentLogin

    IssueCode = Callable[[Family], Awaitable[str]]


@pytest.fixture
async def login(family: Family, open_session: OpenSession) -> ParentLogin:
    return await open_session(family.parent_id)


async def _profiles_html(call: Call, login: ParentLogin, path: str = "/children") -> str:
    page = await call("GET", path, headers=login.headers(csrf=None, origin=None))
    assert (page.status_code, page.headers["cache-control"]) == (200, "no-store")
    assert page.headers["content-type"].startswith("text/html")
    return page.text


def _consent_version(html: str) -> str:
    match = re.search(r'data-consent-version="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _birth_years(html: str) -> list[int]:
    return [int(y) for y in re.findall(r'<option value="(\d{4})">', html)]


async def test_f5_profiles_page_needs_session(call: Call) -> None:
    page = await call("GET", "/children")
    assert (page.status_code, page.headers["cache-control"]) == (303, "no-store")
    where = urlsplit(page.headers["location"])
    assert (where.path, parse_qs(where.query)) == ("/login", {"next": ["/children"]})
    assert 'data-next-url="/children"' in (await call("GET", page.headers["location"])).text


async def test_f4_1_profiles_lists_only_own_family(
    call: Call, seed: Seed, family: Family, add_sibling: AddSibling, login: ParentLogin
) -> None:
    sibling, other = await add_sibling(family), await seed()
    html = await _profiles_html(call, login)
    assert re.findall(r'data-child-card data-child-id="([^"]+)"', html) == [str(family.child_id), str(sibling)]
    assert str(other.child_id) not in html
    assert str(other.device_id) not in html


async def test_f4_5_profiles_never_contain_a_secret(call: Call, family: Family, login: ParentLogin) -> None:
    """No pairing code, fingerprint, key or session id can slip into the rendered HTML."""
    initial = await _profiles_html(call, login)
    code = await _new_code(call, login, str(family.child_id), _consent_version(initial))
    html = await _profiles_html(call, login)
    assert code not in html
    assert login.sid not in html
    assert f'data-device-id="{family.device_id}"' in html


async def _new_code(call: Call, login: ParentLogin, child_id: str, consent: str) -> str:
    body = {"child_id": child_id, "consent_version": consent, "child_consent_confirmed": True}
    answer = await call("POST", "/api/v1/enroll-codes", json=body, headers=login.headers())
    assert answer.status_code == 201  # so the page carries the label the API accepts now
    return str(answer.json()["code"])


def _pairing(code: str, machine: str = "f") -> dict[str, str]:
    """The body of ``POST /enroll``; ``machine`` is one hex digit, a different one for each PC."""
    pubkey = base64.b64encode(b"k" * 32).decode()
    return {"code": code, "agent_pubkey": pubkey, "fingerprint_hash": machine * 64}


async def test_f4_1_open_removal_is_listed_until_done(
    call: Call, app: FastAPI, db: Database, login: ParentLogin
) -> None:
    """Add a child → code → pair → listed → remove → waiting for clean-up → the PC confirms → gone."""
    initial = await _profiles_html(call, login)
    child = {"display_name": "Bình", "birth_year": _birth_years(initial)[-1], "child_consent_confirmed": True}
    created = await call("POST", "/api/v1/children", json=child, headers=login.headers())
    child_id = created.json()["child_id"]
    panel = await _profiles_html(call, login, "/children/list-panel")
    assert f'data-child-id="{child_id}"' in panel

    code = await _new_code(call, login, child_id, _consent_version(initial))
    paired = await call("POST", "/api/v1/enroll", json=_pairing(code))
    assert paired.status_code == 201
    device_id, token = paired.json()["device_id"], paired.json()["access_token"]
    html = await _profiles_html(call, login)
    assert f'data-device-id="{device_id}"' in html
    assert "Máy 1 của Bình" in html

    gone = await call("DELETE", f"/api/v1/devices/{device_id}/profiles/{child_id}", headers=login.headers())
    assert gone.status_code == 204
    html = await _profiles_html(call, login)
    assert f'data-device-id="{device_id}"' not in html
    assert "Đang chờ máy dọn dữ liệu" in html
    assert "Bình, gỡ lúc" in html

    async with db.sessions() as session:
        cmd_id = await session.scalar(
            select(DeviceRemoval.last_cmd_id).where(DeviceRemoval.device_id == uuid.UUID(device_id))
        )
    ack = await call(
        "POST",
        f"/api/v1/commands/{cmd_id}/ack",
        json={"result": "done", "code": ""},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert ack.status_code == 204
    assert "Đang chờ máy dọn dữ liệu" not in await _profiles_html(call, login)


@pytest.mark.parametrize("path", ["/children", "/children/list-panel"])
async def test_nt5_pc_warnings_of_the_last_heartbeat_are_shown(
    call: Call, db: Database, family: Family, login: ParentLogin, path: str
) -> None:
    """T-123: the stored flags reach the real page; a PC without a heartbeat and other flags show nothing."""
    assert "data-device-flag" not in await _profiles_html(call, login, path)
    async with db.sessions() as session, session.begin():
        flags = ["clock_tamper", "dns_tamper", "tray_unavailable"]
        await session.execute(update(Device).where(Device.id == family.device_id).values(last_flags=flags))
    html = await _profiles_html(call, login, path)
    assert re.findall(r'data-device-flag="(\w+)"', html) == ["clock_tamper", "tray_unavailable"]


async def test_f4_1_today_device_has_number(call: Call, family: Family, login: ParentLogin) -> None:
    report = await call("GET", f"/api/v1/children/{family.child_id}/report/today", headers=login.headers())
    assert [d["number"] for d in report.json()["devices"]] == [1]


async def test_f4_1_concurrent_pairings_get_distinct_numbers(
    call: Call, family: Family, issue_code: IssueCode, login: ParentLogin
) -> None:
    codes = [await issue_code(family) for _ in range(5)]
    answers = await asyncio.gather(
        *(
            call("POST", "/api/v1/enroll", json=_pairing(code, machine), peer=f"203.0.113.{i}")
            for i, (code, machine) in enumerate(zip(codes, "abcde", strict=True), start=1)
        )
    )
    assert [a.status_code for a in answers] == [201] * 5
    html = await _profiles_html(call, login)
    for num in range(1, 7):
        assert f"Máy {num} của " in html


async def test_f4_1_number_clash_leaves_the_code_unused(
    call: Call, family: Family, issue_code: IssueCode, login: ParentLogin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two pairings that chose one number (possible on PostgreSQL): the loser changes nothing and can retry."""

    async def taken(*_: object) -> int:
        return 1

    pairing = _pairing(await issue_code(family))
    with monkeypatch.context() as patch:
        patch.setattr(repositories, "_free_pc_number", taken)
        with pytest.raises(IntegrityError):  # the test transport re-raises what a client sees as a 500
            await call("POST", "/api/v1/enroll", json=pairing)
    html = await _profiles_html(call, login)
    assert re.findall(r'class="rule-row pc-row" data-device-id="([^"]+)"', html) == [str(family.device_id)]

    assert (await call("POST", "/api/v1/enroll", json=pairing)).status_code == 201
    html = await _profiles_html(call, login)
    assert "Máy 1 của " in html
    assert "Máy 2 của " in html
