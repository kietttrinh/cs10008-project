"""``GET /children`` on the real app: session, ownership, and the life of a pairing (spec T-095 §2).

Owner: SV-Server · Task: T-095
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import pytest
from ogk_server.infra import repositories
from ogk_server.infra.db import Database
from ogk_server.infra.models import DeviceRemoval
from sqlalchemy import select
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


async def _profiles(call: Call, login: ParentLogin) -> dict[str, Any]:
    page = await call("GET", "/children", headers=login.headers(csrf=None, origin=None))
    assert (page.status_code, page.headers["cache-control"]) == (200, "no-store")
    body: dict[str, Any] = page.json()
    return body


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
    page = await _profiles(call, login)
    assert [c["id"] for c in page["children"]] == [str(family.child_id), str(sibling)]
    assert str(other.child_id) not in str(page)
    assert str(other.device_id) not in str(page)


async def test_f4_5_profiles_never_contain_a_secret(call: Call, family: Family, login: ParentLogin) -> None:
    """Exactly these fields: no pairing code, fingerprint, key or CSRF token can slip in unnoticed."""
    code = await _new_code(call, login, str(family.child_id), (await _profiles(call, login))["consent_version"])
    page = await _profiles(call, login)
    assert set(page) == {"children", "cleanups", "birth_years", "child_limit", "consent_version", "tz"}
    assert set(page["children"][0]) == {"id", "name", "age_preset", "pcs"}
    assert set(page["children"][0]["pcs"][0]) == {"device_id", "number", "online", "last_seen", "only_child"}
    assert code not in str(page)
    assert login.csrf not in str(page)


async def _new_code(call: Call, login: ParentLogin, child_id: str, consent: str) -> str:
    body = {"child_id": child_id, "consent_version": consent}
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
    page = await _profiles(call, login)
    child = {"display_name": "Bình", "birth_year": page["birth_years"][-1]}
    created = await call("POST", "/api/v1/children", json=child, headers=login.headers())
    child_id = created.json()["child_id"]
    pcs = {c["id"]: c["pcs"] for c in (await _profiles(call, login))["children"]}
    assert pcs[child_id] == []

    code = await _new_code(call, login, child_id, page["consent_version"])
    paired = await call("POST", "/api/v1/enroll", json=_pairing(code))
    assert paired.status_code == 201
    device_id, token = paired.json()["device_id"], paired.json()["access_token"]
    (pc,) = {c["id"]: c["pcs"] for c in (await _profiles(call, login))["children"]}[child_id]
    assert (pc["device_id"], pc["number"], pc["only_child"]) == (device_id, 1, True)

    gone = await call("DELETE", f"/api/v1/devices/{device_id}/profiles/{child_id}", headers=login.headers())
    assert gone.status_code == 204
    page = await _profiles(call, login)
    assert {c["id"]: c["pcs"] for c in page["children"]}[child_id] == []
    (waiting,) = page["cleanups"]
    assert set(waiting) == {"device_id", "child_name", "removed_at"}  # no command id, no child id
    assert (waiting["device_id"], waiting["child_name"]) == (device_id, "Bình")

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
    assert (await _profiles(call, login))["cleanups"] == []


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
    (child,) = (await _profiles(call, login))["children"]
    assert [pc["number"] for pc in child["pcs"]] == [1, 2, 3, 4, 5, 6]  # 1 is the PC the family started with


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
    (child,) = (await _profiles(call, login))["children"]
    assert [pc["device_id"] for pc in child["pcs"]] == [str(family.device_id)]

    assert (await call("POST", "/api/v1/enroll", json=pairing)).status_code == 201
    (child,) = (await _profiles(call, login))["children"]
    assert [pc["number"] for pc in child["pcs"]] == [1, 2]
