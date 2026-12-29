"""Owner: SV-UI · Task: T-095 — Parent Dashboard 'Child Profiles' page (/children) tests (F4.1, F4.5, F3.2, F6)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from ogk_server.application.ports import Actor
from ogk_server.auth.deps import current_parent, current_session
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.infra.uow import get_read_uow
from ogk_server.main import create_app
from ogk_server.web import pages as web_pages
from ogk_server.web.i18n import tr_for
from ogk_server.web.nav import DEMO_URLS, PROFILES, urls_for
from ogk_server.web.report_presenter import present_today
from ogk_server.web.viewmodels import (
    ChildProfileVM,
    ChildSummaryVM,
    ChildTodayVM,
    DeviceVM,
    PairedPcVM,
    PendingCleanupVM,
    ProfilesPageVM,
)

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"
T095_TEMPLATES = ("profiles.html", "_profiles.html", "base.html")
T095_SCRIPTS = ("profiles_page.js",)


def _fake_session(locale: str = "vi") -> Any:
    parent = SimpleNamespace(id=uuid.uuid4(), locale=locale)
    session = SimpleNamespace(csrf_secret="c" * 32)  # pragma: allowlist secret
    return SimpleNamespace(parent=parent, session=session)


def _client_with_profiles(
    monkeypatch: pytest.MonkeyPatch,
    vm: ProfilesPageVM,
    *,
    children_summary: list[ChildSummaryVM] | None = None,
    locale: str = "vi",
) -> TestClient:
    app = create_app()
    fake_sess = _fake_session(locale)
    fake_actor = Actor(role="parent", id=fake_sess.parent.id)
    summary = (
        children_summary
        if children_summary is not None
        else [ChildSummaryVM(id=c.id, name=c.name, age_preset=c.age_preset) for c in vm.children]
    )

    class _FakeListChildren:
        def __init__(self, *_args: object) -> None:
            pass

        async def __call__(self, _actor: Actor) -> list[ChildSummaryVM]:
            return summary

    class _FakeGetProfiles:
        def __init__(self, *_args: object) -> None:
            pass

        async def __call__(self, _actor: Actor) -> ProfilesPageVM:
            return vm

    monkeypatch.setattr(web_pages, "ListChildren", _FakeListChildren)
    monkeypatch.setattr(web_pages, "GetChildProfiles", _FakeGetProfiles)
    monkeypatch.setitem(app.state._state, "field_cipher", object())
    clock: Any = SimpleNamespace(monotonic=lambda: 1000.0)
    monkeypatch.setitem(app.state._state, "clock", clock)
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(60, 60.0, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", ())
    app.dependency_overrides[current_session] = lambda: fake_sess
    app.dependency_overrides[current_parent] = lambda: fake_actor
    app.dependency_overrides[get_read_uow] = lambda: object()
    return TestClient(app)


def _sample_vm(*, at_limit: bool = False, with_cleanups: bool = True) -> ProfilesPageVM:
    child = ChildProfileVM(
        id="11111111-1111-1111-1111-111111111111",
        name="An",
        age_preset="6-11",
        pcs=[
            PairedPcVM(
                device_id="22222222-2222-2222-2222-222222222222",
                number=1,
                online=True,
                last_seen="2026-12-26T08:00:00+00:00",
                only_child=True,
            )
        ],
    )
    cleanups = (
        [
            PendingCleanupVM(
                device_id="33333333-3333-3333-3333-333333333333",
                child_name="Bình",
                removed_at="2026-12-26T08:00:00+00:00",
            ),
            PendingCleanupVM(
                device_id="44444444-4444-4444-4444-444444444444",
                child_name=None,
                removed_at="2026-12-26T09:30:00+00:00",
            ),
        ]
        if with_cleanups
        else []
    )
    return ProfilesPageVM(
        children=[child],
        cleanups=cleanups,
        birth_years=[2020, 2019, 2018],
        child_limit=1 if at_limit else 10,
        consent_version="0000111122223333",
        child_consent_max_birth_year=2019,
        tz="Asia/Ho_Chi_Minh",
    )


def test_f4_1_profiles_page_renders_children_cleanups_and_forms(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _sample_vm(at_limit=False, with_cleanups=True)
    vi_resp = _client_with_profiles(monkeypatch, vm, locale="vi").get(PROFILES)
    assert vi_resp.status_code == 200
    assert vi_resp.headers["cache-control"] == "no-store"
    assert vi_resp.headers["content-language"] == "vi"
    assert "Máy 1 của An" in vi_resp.text
    assert "Đang chờ máy dọn dữ liệu" in vi_resp.text
    assert "15:00" in vi_resp.text  # 08:00 UTC converted to Asia/Ho_Chi_Minh (+07:00)
    assert "Hồ sơ đã xóa" in vi_resp.text
    assert 'data-consent-version="0000111122223333"' in vi_resp.text
    assert 'data-child-limit="10"' in vi_resp.text
    assert 'id="profiles-intro"' in vi_resp.text
    assert 'id="profiles-list"' in vi_resp.text
    assert vi_resp.text.index('id="profiles-intro"') < vi_resp.text.index('id="profiles-list"')
    assert "data-child-code-box" in vi_resp.text
    assert "pair-split" in vi_resp.text
    assert "data-add-child-form" in vi_resp.text
    assert "data-consent-box" in vi_resp.text
    assert "data-delete-child-open" in vi_resp.text
    assert "Xóa hồ sơ trẻ" in vi_resp.text

    en_resp = _client_with_profiles(monkeypatch, vm, locale="en").get(f"{PROFILES}?lang=en")
    assert en_resp.status_code == 200
    assert en_resp.headers["content-language"] == "en"
    assert "An&#39;s PC 1" in en_resp.text or "An's PC 1" in en_resp.text
    assert "Waiting for the PC to clean up" in en_resp.text
    assert "Deleted profile" in en_resp.text
    assert "Delete child profile" in en_resp.text

    at_limit_resp = _client_with_profiles(monkeypatch, _sample_vm(at_limit=True, with_cleanups=False), locale="en").get(
        PROFILES
    )
    assert at_limit_resp.status_code == 200
    assert "data-add-child-form" not in at_limit_resp.text
    assert "at most 1 child profiles" in at_limit_resp.text
    assert "Waiting for the PC to clean up" not in at_limit_resp.text

    custom_vm = ProfilesPageVM(
        children=[ChildProfileVM(id="55555555-5555-5555-5555-555555555555", name="Minh", age_preset="custom", pcs=[])],
        cleanups=[],
        birth_years=[2023],
        child_limit=10,
        consent_version="0000111122223333",
        child_consent_max_birth_year=2019,
        tz="Asia/Ho_Chi_Minh",
    )
    custom_resp = _client_with_profiles(monkeypatch, custom_vm, locale="vi").get(PROFILES)
    assert custom_resp.status_code == 200
    assert ">custom<" not in custom_resp.text


def test_f4_1_profiles_list_panel_and_home_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _sample_vm(with_cleanups=False)
    client = _client_with_profiles(monkeypatch, vm, locale="en")
    panel = client.get("/children/list-panel")
    assert panel.status_code == 200
    assert panel.headers["cache-control"] == "no-store"
    assert "<!DOCTYPE html>" not in panel.text
    assert 'data-device-id="22222222-2222-2222-2222-222222222222"' in panel.text

    empty_vm = ProfilesPageVM(
        children=[],
        cleanups=[],
        birth_years=[2020],
        child_limit=10,
        consent_version="0000111122223333",
        child_consent_max_birth_year=2019,
        tz="Asia/Ho_Chi_Minh",
    )
    empty_client = _client_with_profiles(monkeypatch, empty_vm, children_summary=[], locale="vi")
    home_resp = empty_client.get("/", follow_redirects=False)
    assert home_resp.status_code == 303
    assert home_resp.headers["location"] == PROFILES
    assert home_resp.headers["cache-control"] == "no-store"

    assert not (WEB_DIR / "templates" / "no_children.html").exists()
    real_nav = urls_for("11111111-1111-1111-1111-111111111111", "today", [])
    assert real_nav.profiles == PROFILES
    assert DEMO_URLS.profiles == ""


def test_f4_1_today_report_uses_numbered_pc_name() -> None:
    vm = ChildTodayVM(
        child_id="11111111-1111-1111-1111-111111111111",
        name="An",
        day="2026-12-26",
        used_sec=600,
        quota_sec=3600,
        blocked_count=0,
        devices=[
            DeviceVM(id="dev-1", hostname="PC-OLD", online=True, last_seen="2026-12-26T08:00:00+00:00", number=2),
            DeviceVM(id="dev-2", hostname="Demo-PC", online=False, last_seen="", number=0),
        ],
    )
    vi_display = present_today(vm, tr_for("vi"))
    assert [d.hostname for d in vi_display.devices] == ["Máy 2 của An", "Demo-PC"]

    en_display = present_today(vm, tr_for("en"))
    assert [d.hostname for d in en_display.devices] == ["An's PC 2", "Demo-PC"]


def test_f4_5_profiles_js_security_and_polling() -> None:
    js_path = WEB_DIR / "static" / "profiles_page.js"
    assert js_path.exists()
    source = js_path.read_text(encoding="utf-8")
    assert "performance.now" in source
    assert "visibilitychange" in source
    assert "AbortController" in source
    assert "/children/list-panel" in source
    assert "/api/v1/children" in source
    assert "/api/v1/enroll-codes" in source
    assert "X-CSRF-Token" in source
    assert "consent_outdated" in source
    assert "child_limit" in source
    assert "ogk:lang-changed" in source
    assert "activePairs" in source
    assert "data-delete-child-confirm-btn" in source
    assert "delete-child-unfinished" in source
    assert 'target.closest(".pc-row")' in source
    assert "resp.redirected" in source
    assert "lastListHtml" in source
    assert "data-child-limit" in source
    assert "scrollIntoView" in source
    assert "30000" in source  # 30-second timeout for delete-data
    assert "localStorage" not in source
    assert "sessionStorage" not in source
    assert "console.log" not in source


def test_f4_1_profiles_templates_no_safe_and_no_cdn() -> None:
    forbidden = re.compile(r"\|\s*safe\b|https?://|//cdn\.|innerHTML\s*=", re.IGNORECASE)
    for name in T095_TEMPLATES:
        text = (WEB_DIR / "templates" / name).read_text(encoding="utf-8")
        assert not forbidden.search(text), f"Forbidden pattern in template {name}"
    for name in T095_SCRIPTS:
        text = (WEB_DIR / "static" / name).read_text(encoding="utf-8")
        assert not re.search(r"https?://|//cdn\.", text, re.IGNORECASE), f"External URL in script {name}"
    assert datetime(2026, 12, 26, tzinfo=UTC).year == 2026
