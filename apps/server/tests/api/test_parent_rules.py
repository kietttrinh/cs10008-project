"""The rule routes (T-032): categories, domains, apps, SafeSearch and the age preset, end to end.

Most tests override ``current_parent`` with an actor; the session, CSRF and ``Origin`` checks are
proven once per route in the parametrised tests at the top, with a real session.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from ogk_core.domain.schedule import Schedule
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor
from ogk_server.auth.deps import current_parent
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Policy
from sqlalchemy import select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddPolicy, Family, OpenSession, Seed

    Call = Callable[..., Awaitable[httpx.Response]]

HASH = "ab" * 32
PARENT_IP = "198.51.100.20"
BASE = "/api/v1/children"

# (id, method, path after /children/{cid}, JSON body or None)
ROUTES: list[tuple[str, str, str, dict[str, Any] | None]] = [
    ("preset", "POST", "/preset", {"base_version": 41, "preset": "6-11"}),
    ("category", "PUT", "/categories/social", {"verdict": "block", "budget_min": None}),
    ("domain-put", "PUT", "/domains/chat.example", {"category": "social", "verdict": "block"}),
    ("domain-delete", "DELETE", "/domains/chat.example", None),
    ("app-hash-put", "PUT", f"/apps/by-hash/{HASH}", {"name": "game.exe", "category": "games", "verdict": "block"}),
    ("app-hash-delete", "DELETE", f"/apps/by-hash/{HASH}", None),
    ("app-name-put", "PUT", "/apps/by-name/game.exe", {"category": "games", "verdict": "limit"}),
    ("app-name-delete", "DELETE", "/apps/by-name/game.exe", None),
    ("safesearch", "PUT", "/safesearch", {"level": "off"}),
]
WRITING = [route for route in ROUTES if route[0] not in ("domain-delete", "app-hash-delete", "app-name-delete")]


def _request(child_id: uuid.UUID | str, route: tuple[str, str, str, dict[str, Any] | None]) -> dict[str, Any]:
    _, method, path, body = route
    kwargs: dict[str, Any] = {"method": method, "path": f"{BASE}/{child_id}{path}"}
    return kwargs | ({} if body is None else {"json": body})


def _login(app: FastAPI, actor: Actor) -> None:
    app.dependency_overrides[current_parent] = lambda: actor


async def _seed_v41(family: Family, add_policy: AddPolicy, **fields: Any) -> dict[str, Any]:
    base = default_policy_body(family.child_id) | fields
    open_week = Schedule.all_open()
    body = next_body(
        base,
        PolicyEdit(60, 120, open_week, open_week),
        policy_id=uuid.uuid4(),
        version=41,
        issued_at=datetime(2026, 12, 8, 9, 0, tzinfo=UTC),
        display="Bố",
    )
    await add_policy(family.child_id, 41, body=body, signature=b"s" * 64, kid="srv-2026-11")
    return body


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _policies(db: Database) -> list[Policy]:
    async with db.sessions() as session:
        return list(await session.scalars(select(Policy).order_by(Policy.version)))


async def _audit_actions(db: Database) -> list[str]:
    async with db.sessions() as session:
        return [row.action for row in await session.scalars(select(AuditLog).order_by(AuditLog.seq))]


@pytest.fixture
async def mother(app: FastAPI, family: Family) -> Family:
    _login(app, Actor.parent(family.parent_id, display="Mẹ"))
    return family


# --- the session, CSRF and ownership checks of every route ------------------------------------


@pytest.mark.parametrize("route", ROUTES, ids=[r[0] for r in ROUTES])
async def test_f2_4_rules_without_session_is_401(
    call: Call, family: Family, add_policy: AddPolicy, db: Database, route: Any
) -> None:
    await _seed_v41(family, add_policy)
    _assert_problem(await call(**_request(family.child_id, route)), 401, "not_authenticated")
    assert len(await _policies(db)) == 1


@pytest.mark.parametrize("route", ROUTES, ids=[r[0] for r in ROUTES])
async def test_f2_4_rules_require_csrf(
    call: Call, family: Family, add_policy: AddPolicy, db: Database, open_session: OpenSession, route: Any
) -> None:
    await _seed_v41(family, add_policy)
    login = await open_session(family.parent_id)
    for headers in (
        login.headers(csrf=None),  # no token
        login.headers(csrf="wrong"),  # wrong token
        login.headers(origin="https://evil.test"),  # another site
        login.headers(origin=None),  # no Origin or Referer
    ):
        _assert_problem(await call(**_request(family.child_id, route), headers=headers), 403, "csrf_failed")
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


@pytest.mark.parametrize("route", ROUTES, ids=[r[0] for r in ROUTES])
async def test_f2_4_rules_other_parents_child_is_404(
    call: Call, app: FastAPI, seed: Seed, add_policy: AddPolicy, db: Database, route: Any
) -> None:
    family, stranger = await seed(), await seed()
    await _seed_v41(family, add_policy)
    _login(app, Actor.parent(stranger.parent_id, display="Cô"))
    _assert_problem(await call(**_request(family.child_id, route)), 404, "not_found")
    _assert_problem(await call(**_request(uuid.uuid4(), route)), 404, "not_found")  # same answer as "no such child"
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


@pytest.mark.parametrize("route", ROUTES, ids=[r[0] for r in ROUTES])
async def test_f2_4_rules_require_parent_actor(
    call: Call, app: FastAPI, family: Family, add_policy: AddPolicy, db: Database, route: Any
) -> None:
    await _seed_v41(family, add_policy)
    _login(app, Actor.child_view(family.child_id))
    _assert_problem(await call(**_request(family.child_id, route)), 404, "not_found")
    assert len(await _policies(db)) == 1


# --- single-rule edits: no base_version, new version, audit -----------------------------------


async def test_f2_4_put_category_blocks_and_sets_a_budget(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    body = {"verdict": "limit", "budget_min": 30}
    response = await call("PUT", f"{BASE}/{mother.child_id}/categories/games", json=body, peer=PARENT_IP)
    assert (response.status_code, response.json()) == (200, {"version": 42, "changed": True})
    stored = (await _policies(db))[-1].body
    assert stored["category_verdicts"]["games"] == "limit"
    assert stored["budgets"] == [{"category": "games", "minutes": 30}]
    assert stored["set_by"]["display"] == "Mẹ"  # NT4: the author is stamped on the new version
    assert await _audit_actions(db) == ["policy.category_updated", "policy.budget_updated"]


async def test_f2_4_setting_the_value_in_force_is_a_noop(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy, safesearch="off")
    response = await call("PUT", f"{BASE}/{mother.child_id}/safesearch", json={"level": "off"})
    assert response.json() == {"version": 41, "changed": False}
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


async def test_f2_3_put_and_delete_a_domain_rule(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    url = f"{BASE}/{mother.child_id}/domains/Chat.Example."  # case and the trailing dot are normalised
    assert (await call("PUT", url, json={"category": "social", "verdict": "block"})).json() == {
        "version": 42,
        "changed": True,
    }
    assert (await _policies(db))[-1].body["domains"] == [
        {"suffix": "chat.example", "category": "social", "verdict": "block"}
    ]
    assert (await call("DELETE", url)).json() == {"version": 43, "changed": True}
    assert (await _policies(db))[-1].body["domains"] == []
    assert (await call("DELETE", url)).json() == {"version": 43, "changed": False}  # removing an absent rule
    assert await _audit_actions(db) == ["policy.domain_blocked", "policy.domain_unblocked"]


async def test_f2_1_put_apps_by_hash_and_by_name_coexist(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    root = f"{BASE}/{mother.child_id}/apps"
    await call("PUT", f"{root}/by-name/Game.exe", json={"category": "games", "verdict": "limit"})
    await call("PUT", f"{root}/by-hash/{HASH}", json={"name": "game.exe", "category": "games", "verdict": "block"})
    rules = (await _policies(db))[-1].body["apps"]
    assert [(r["sha256"], r["name"], r["verdict"]) for r in rules] == [
        (None, "Game.exe", "limit"),
        (HASH, "game.exe", "block"),
    ]
    assert (await call("DELETE", f"{root}/by-hash/{HASH}")).json()["changed"] is True
    assert [r["sha256"] for r in (await _policies(db))[-1].body["apps"]] == [None]


async def test_f2_5_put_safesearch(call: Call, mother: Family, add_policy: AddPolicy, db: Database) -> None:
    await _seed_v41(mother, add_policy)
    response = await call("PUT", f"{BASE}/{mother.child_id}/safesearch", json={"level": "moderate"})
    assert response.json() == {"version": 42, "changed": True}
    assert await _audit_actions(db) == ["policy.safesearch_updated"]


# --- the preset ---------------------------------------------------------------------------------


async def test_f2_4_preset_applies_once_and_again_is_a_noop(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    url = f"{BASE}/{mother.child_id}/preset"
    first = await call("POST", url, json={"base_version": 41, "preset": "6-11"})
    assert first.json() == {"version": 42, "changed": True}
    body = (await _policies(db))[-1].body
    assert body["category_verdicts"]["social"] == "block"
    assert {d["suffix"] for d in body["domains"]} >= {"olm.vn", "wikipedia.org"}  # rows of data/categories.csv
    actions = await _audit_actions(db)
    assert actions[-1] == "policy.preset_applied" and "policy.domain_rule_updated" not in actions
    again = await call("POST", url, json={"base_version": 42, "preset": "6-11"})
    assert again.json() == {"version": 42, "changed": False}


async def test_f2_4_preset_with_a_stale_base_version_is_409(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database
) -> None:
    await _seed_v41(mother, add_policy)
    response = await call("POST", f"{BASE}/{mother.child_id}/preset", json={"base_version": 40, "preset": "6-11"})
    _assert_problem(response, 409, "policy_conflict")
    assert response.json()["current_version"] == 41 and len(await _policies(db)) == 1


# --- refusals ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "suffix", ["moet.gov.vn", "portal.moet.gov.vn", "MOET.GOV.VN", "moet.gov.vn.", "Portal.Moet.Gov.Vn.."]
)
@pytest.mark.parametrize("verdict", ["block", "limit"])
async def test_f2_3_block_nt6_domain_is_422(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database, suffix: str, verdict: str
) -> None:
    await _seed_v41(mother, add_policy)
    response = await call(
        "PUT", f"{BASE}/{mother.child_id}/domains/{suffix}", json={"category": "education", "verdict": verdict}
    )
    _assert_problem(response, 422, "nt6_protected")
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


async def test_f2_3_allow_nt6_domain_and_block_its_parent_are_accepted(
    call: Call, mother: Family, add_policy: AddPolicy
) -> None:
    await _seed_v41(mother, add_policy)
    ok = await call(
        "PUT", f"{BASE}/{mother.child_id}/domains/moet.gov.vn", json={"category": "education", "verdict": "allow"}
    )
    assert ok.status_code == 200
    parent = await call(
        "PUT", f"{BASE}/{mother.child_id}/domains/gov.vn", json={"category": "adult", "verdict": "block"}
    )
    assert parent.status_code == 200


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PUT", "/domains/com", {"category": "games", "verdict": "block"}),  # a whole TLD
        ("PUT", "/domains/bad host.example", {"category": "games", "verdict": "block"}),
        ("PUT", "/domains/b%C3%BCcher.example", {"category": "games", "verdict": "block"}),  # Unicode: punycode only
        ("PUT", "/domains/x.example", {"category": "cooking", "verdict": "block"}),  # outside the six
        ("PUT", "/domains/x.example", {"category": "games", "verdict": "maybe"}),
        ("PUT", "/domains/x.example", {"category": "games", "verdict": "block", "extra": 1}),
        ("PUT", "/domains/x.example", {"category": "games", "verdict": "block", "base_version": 41}),
        ("PUT", "/domains/x.example", None),
        ("PUT", f"/apps/by-hash/{HASH.upper()}", {"name": "a.exe", "category": "games", "verdict": "block"}),
        ("PUT", f"/apps/by-hash/{HASH[:-1]}", {"name": "a.exe", "category": "games", "verdict": "block"}),
        ("PUT", f"/apps/by-hash/{HASH}", {"name": "a/b.exe", "category": "games", "verdict": "block"}),
        ("PUT", f"/apps/by-hash/{HASH}", {"name": "", "category": "games", "verdict": "block"}),
        ("PUT", "/apps/by-name/a%5Cb.exe", {"category": "games", "verdict": "block"}),
        ("PUT", "/categories/cooking", {"verdict": "block", "budget_min": None}),
        ("PUT", "/categories/games", {"verdict": "block", "budget_min": 1441}),
        ("PUT", "/categories/games", {"verdict": "block", "budget_min": -1}),
        ("PUT", "/categories/games", {"verdict": "block", "budget_min": 4.5}),
        ("PUT", "/categories/games", {"verdict": "block", "budget_min": "30"}),
        ("PUT", "/safesearch", {"level": "high"}),
        ("POST", "/preset", {"base_version": 41, "preset": "12-15"}),  # no table yet
        ("POST", "/preset", {"preset": "6-11"}),  # the preset keeps base_version
    ],
)
async def test_f2_4_bad_input_is_422_and_writes_nothing(
    call: Call, mother: Family, add_policy: AddPolicy, db: Database, method: str, path: str, body: Any
) -> None:
    await _seed_v41(mother, add_policy)
    kwargs: dict[str, Any] = {} if body is None else {"json": body}
    _assert_problem(await call(method, f"{BASE}/{mother.child_id}{path}", **kwargs), 422, "invalid_request")
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


async def test_f2_4_rule_limit_reached_is_409(call: Call, mother: Family, add_policy: AddPolicy, db: Database) -> None:
    apps = [{"sha256": None, "name": f"a{i}.exe", "category": "games", "verdict": "limit"} for i in range(2000)]
    await _seed_v41(mother, add_policy, apps=apps)
    response = await call(
        "PUT", f"{BASE}/{mother.child_id}/apps/by-name/one-more.exe", json={"category": "games", "verdict": "limit"}
    )
    _assert_problem(response, 409, "rule_limit_reached")
    assert len(await _policies(db)) == 1 and await _audit_actions(db) == []


# --- nudge, logs ---------------------------------------------------------------------------------


async def test_f2_4_nudge_runs_once_after_a_change_and_never_on_a_noop(
    call: Call, app: FastAPI, mother: Family, add_policy: AddPolicy
) -> None:
    calls: list[tuple[uuid.UUID, int]] = []

    class Recorder:
        async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
            calls.append((child_id, version))

    app.state.policy_nudger = Recorder()
    await _seed_v41(mother, add_policy)
    url = f"{BASE}/{mother.child_id}/safesearch"
    await call("PUT", url, json={"level": "off"})
    await call("PUT", url, json={"level": "off"})
    assert calls == [(mother.child_id, 42)]


async def test_f2_4_rule_routes_log_ids_only(call: Call, mother: Family, add_policy: AddPolicy) -> None:
    await _seed_v41(mother, add_policy)
    with capture_logs() as logs:
        await call(
            "PUT",
            f"{BASE}/{mother.child_id}/domains/secret-site.example",
            json={"category": "games", "verdict": "block"},
        )
        await call(
            "PUT",
            f"{BASE}/{mother.child_id}/apps/by-hash/{HASH}",
            json={"name": "secretgame.exe", "category": "games", "verdict": "block"},
        )
    text = repr(logs)
    assert "secret-site" not in text and "secretgame" not in text and HASH not in text and "Mẹ" not in text
    assert any(event.get("event") == "policy_published" for event in logs)


async def test_f2_4_custom_rule_cap_is_409(call: Call, mother: Family, add_policy: AddPolicy, db: Database) -> None:
    domains = [{"suffix": f"d{i}.example", "category": "games", "verdict": "limit"} for i in range(500)]
    await _seed_v41(mother, add_policy, domains=domains)
    root = f"{BASE}/{mother.child_id}/domains"
    _assert_problem(
        await call("PUT", f"{root}/one-more.example", json={"category": "games", "verdict": "limit"}),
        409,
        "rule_limit_reached",
    )
    assert (await call("PUT", f"{root}/d0.example", json={"category": "games", "verdict": "block"})).status_code == 200
    assert (await call("DELETE", f"{root}/d1.example")).status_code == 200
    assert len(await _policies(db)) == 3  # v41, the replacement and the removal; the refused one wrote nothing
