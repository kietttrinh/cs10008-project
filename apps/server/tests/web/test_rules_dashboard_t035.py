"""Owner: SV-UI · Task: T-035 — Parent dashboard app/domain rules page tests (F2.1–F2.5, NT5, NT6)."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient
from ogk_server.main import app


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
    resp = client.post("/web/demo/rules", data={"action": "safesearch", "level": "moderate"})
    assert resp.status_code == 403


def test_nt6_rules_post_rejects_blocking_nt6_domain() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/rules?lang=en")
    csrf = _extract_csrf(page.text)

    for verdict in ("block", "limit"):
        resp = client.post(
            "/web/demo/rules",
            headers={"X-CSRF-Token": csrf},
            data={"action": "domain_add", "suffix": "moet.gov.vn", "category": "education", "verdict": verdict},
        )
        assert resp.status_code == 422
        body = resp.json()
        assert (body.get("code") or body.get("detail")) == "nt6_protected"

    # Allowing an NT6 domain is permitted
    ok = client.post(
        "/web/demo/rules",
        headers={"X-CSRF-Token": csrf},
        data={"action": "domain_add", "suffix": "moet.gov.vn", "category": "education", "verdict": "allow"},
    )
    assert ok.status_code == 200
    assert "moet.gov.vn" in ok.text


def test_f2_4_rules_post_validates_suffix_exe_and_budget() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/rules")
    csrf = _extract_csrf(page.text)
    headers = {"X-CSRF-Token": csrf}

    bad_payloads = [
        {"action": "domain_add", "suffix": "com", "category": "social", "verdict": "block"},
        {"action": "domain_add", "suffix": "https://a.example", "category": "social", "verdict": "block"},
        {"action": "app_add", "exe": "../cmd.exe", "category": "games", "verdict": "block"},
        {"action": "category", "category": "games", "verdict": "limit", "budget_min": "2000"},
        {"action": "safesearch", "level": "invalid"},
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
        data={"action": "domain_add", "suffix": "study.example", "category": "education", "verdict": "allow"},
    )
    assert dom_add.status_code == 200
    assert "study.example" in dom_add.text and "Rules updated." in dom_add.text

    dom_del = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"action": "domain_delete", "suffix": "olm.vn"},
    )
    assert dom_del.status_code == 200
    assert "olm.vn" not in dom_del.text

    app_add = client.post(
        "/web/demo/rules?lang=en",
        headers=headers,
        data={"action": "app_add", "exe": "roblox.exe", "category": "games", "verdict": "limit"},
    )
    assert app_add.status_code == 200
    assert "roblox.exe" in app_add.text

    preset = client.post("/web/demo/rules?lang=en", headers=headers, data={"action": "preset", "preset": "6-11"})
    assert preset.status_code == 200
    assert "Rules updated." in preset.text


def test_f2_4_rules_js_asset_served() -> None:
    client = TestClient(app)
    resp = client.get("/web/static/rules_page.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]
