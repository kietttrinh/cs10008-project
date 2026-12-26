"""Owner: SV-UI · Task: T-035 — Parent dashboard app/domain rules page tests (F2.1–F2.5, NT5, NT6)."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient
from ogk_server.main import create_app

with pytest.MonkeyPatch.context() as _env:
    _env.setenv("OGK_ENV", "dev")  # the demo routes exist only in dev (T-104)
    app = create_app()


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_f2_4_rules_page_renders_categories_domains_apps_vi_en() -> None:
    client = TestClient(app)
    vi = client.get("/web/demo/rules?lang=vi")
    assert vi.status_code == 200
    assert vi.headers["content-language"] == "vi"
    assert "accept-language" in vi.headers["vary"].lower()
    assert "Quy tắc ứng dụng &amp; trang web" in vi.text
    assert "Con sẽ thấy thay đổi này trong nhật ký." in vi.text
    assert "v42" in vi.text
    assert "olm.vn" in vi.text and "minecraft.exe" in vi.text
    assert "sha256:00000000" in vi.text
    assert 'aria-current="page"' in vi.text

    en = client.get("/web/demo/rules?lang=en")
    assert en.status_code == 200
    assert en.headers["content-language"] == "en"
    assert "App &amp; website rules" in en.text
    assert "Apply 6–11 age preset" in en.text
    assert "/web/static/rules_page.js" in en.text


def test_f2_4_rules_post_requires_csrf() -> None:
    client = TestClient(app)
    client.get("/web/demo/rules")
    resp = client.post("/web/demo/rules", data={"rule_action": "safesearch", "level": "moderate"})
    assert resp.status_code == 403


def test_nt6_rules_post_rejects_blocking_nt6_domain() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/rules?lang=en")
    csrf = _extract_csrf(page.text)

    for verdict in ("block", "limit"):
        resp = client.post(
            "/web/demo/rules",
            headers={"X-CSRF-Token": csrf},
            data={"rule_action": "domain_add", "suffix": "moet.gov.vn", "category": "education", "verdict": verdict},
        )
        assert resp.status_code == 422
        body = resp.json()
        assert (body.get("code") or body.get("detail")) == "nt6_protected"

    # Allowing an NT6 domain is permitted
    ok = client.post(
        "/web/demo/rules",
        headers={"X-CSRF-Token": csrf},
        data={"rule_action": "domain_add", "suffix": "moet.gov.vn", "category": "education", "verdict": "allow"},
    )
    assert ok.status_code == 200
    assert "moet.gov.vn" in ok.text


def test_f2_4_rules_post_validates_suffix_exe_and_budget() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/rules")
    csrf = _extract_csrf(page.text)
    headers = {"X-CSRF-Token": csrf}

    bad_payloads = [
        {"rule_action": "domain_add", "suffix": "com", "category": "social", "verdict": "block"},
        {"rule_action": "domain_add", "suffix": "https://a.example", "category": "social", "verdict": "block"},
        {"rule_action": "app_add", "exe": "../cmd.exe", "category": "games", "verdict": "block"},
        {"rule_action": "category", "category": "games", "verdict": "limit", "budget_min": "2000"},
        {"rule_action": "safesearch", "level": "invalid"},
        {"action": "safesearch", "level": "moderate"},  # legacy field name is rejected
    ]
    for data in bad_payloads:
        resp = client.post("/web/demo/rules", headers=headers, data=data)
        assert resp.status_code == 422, f"Expected 422 for {data}"


def test_f2_4_rules_post_mutations_return_updated_partial() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/rules?lang=en")
    csrf = _extract_csrf(page.text)
    headers = {"X-CSRF-Token": csrf}

    dom_add = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"rule_action": "domain_add", "suffix": "xn--hcttp-6qa7f.vn", "category": "education", "verdict": "allow"},
    )
    assert dom_add.status_code == 200
    assert "xn--hcttp-6qa7f.vn" in dom_add.text and "Rules updated." in dom_add.text
    assert "v43" in dom_add.text  # version pill inside #rules-panel updates on swap

    dom_del = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"rule_action": "domain_delete", "suffix": "olm.vn"},
    )
    assert dom_del.status_code == 200
    assert "olm.vn" not in dom_del.text

    app_add = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"rule_action": "app_add", "exe": "roblox.exe", "category": "games", "verdict": "limit"},
    )
    assert app_add.status_code == 200
    assert "roblox.exe" in app_add.text

    # Deleting by-name does not remove a by-hash rule of the same exe name (minecraft.exe has sha256 in fixture)
    del_by_name = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"rule_action": "app_delete", "exe": "minecraft.exe"},
    )
    assert del_by_name.status_code == 200
    assert "minecraft.exe" in del_by_name.text and "sha256:00000000" in del_by_name.text

    preset = client.post("/web/demo/rules?lang=en", headers=headers, data={"rule_action": "preset", "preset": "6-11"})
    assert preset.status_code == 200
    assert "Rules updated." in preset.text


def test_f2_4_rules_js_asset_served() -> None:
    client = TestClient(app)
    resp = client.get("/web/static/rules_page.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]
