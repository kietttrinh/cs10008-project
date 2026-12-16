"""Owner: SV-UI · Task: T-025 — Dashboard base, login, quota form, and 7x48 schedule grid (F1.1, F1.2, F6.2, NT5)."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient
from ogk_core.domain.schedule import Schedule
from ogk_server.main import app
from ogk_server.web.viewmodels import load_schedule

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web" / "templates"
STATIC_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web" / "static"

client = TestClient(app)


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert m is not None, "Missing csrf-token meta tag"
    return m.group(1)


def test_f1_1_templates_no_safe_and_no_external_cdn() -> None:
    html_files = list(TEMPLATES_DIR.glob("*.html"))
    assert len(html_files) >= 5
    for path in html_files:
        text = path.read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, f"Forbidden |safe in {path.name}"
        assert "http://" not in text and "https://" not in text, f"External URL/CDN in {path.name}"
    static_files = list(STATIC_DIR.glob("*.css")) + list(STATIC_DIR.glob("*.js"))
    assert len(static_files) >= 2
    for path in static_files:
        text = path.read_text(encoding="utf-8")
        assert "http://" not in text and "https://" not in text, f"External URL/CDN in {path.name}"


def test_f1_1_login_page_renders_vi_en_totp_and_errors() -> None:
    vi = client.get("/web/demo/login?lang=vi")
    assert vi.status_code == 200
    assert "<h1>Đăng nhập</h1>" in vi.text
    assert "Quên mật khẩu?" in vi.text and "Đăng ký" in vi.text
    assert 'name="email"' in vi.text and 'name="password"' in vi.text
    assert 'name="totp_code"' not in vi.text
    csrf = _extract_csrf(vi.text)

    en = client.get("/web/demo/login?lang=en&error=invalid_credentials&totp=1&locked_until=2026-10-27T21:05:00%2B00:00")
    assert en.status_code == 200
    assert "<h1>Sign in</h1>" in en.text
    assert "Forgot password?" in en.text and "Sign up" in en.text
    assert "Invalid email or password." in en.text
    assert 'name="totp_code"' in en.text
    assert "Account temporarily locked until" in en.text and "PM" in en.text

    # Non-ISO locked_until spoofing attempt is silently ignored
    spoof = client.get("/web/demo/login?lang=en&locked_until=Call+fake+support+555-0199")
    assert spoof.status_code == 200
    assert "fake support" not in spoof.text

    # Unknown error code falls back safely without leaking raw HTML
    xss = client.get("/web/demo/login?lang=en&error=<script>alert(1)</script>")
    assert xss.status_code == 200
    assert "<script>alert(1)</script>" not in xss.text
    assert "Unable to sign in right now." in xss.text

    # POST /web/demo/login: 403 without CSRF, 401 on wrong email, 303 redirect on parent@ogk.example
    wrong_form = {"email": "wrong@example.test", "password": "demo"}  # pragma: allowlist secret
    ok_form = {"email": "parent@ogk.example", "password": "demo"}  # pragma: allowlist secret
    no_csrf = client.post("/web/demo/login?lang=en", data=ok_form)
    assert no_csrf.status_code == 403
    bad_login = client.post("/web/demo/login?lang=en", headers={"X-CSRF-Token": csrf}, data=wrong_form)
    assert bad_login.status_code == 401
    assert "Invalid email or password." in bad_login.text
    ok_login = client.post(
        "/web/demo/login?lang=en",
        headers={"X-CSRF-Token": csrf},
        data=ok_form,
        follow_redirects=False,
    )
    assert ok_login.status_code == 303
    assert ok_login.headers["location"] == "/web/demo/schedule?lang=en"


def test_f1_2_schedule_page_renders_7x48_grid_and_quotas_vi_en() -> None:
    sched = load_schedule()
    vi = client.get("/web/demo/schedule?lang=vi")
    assert vi.status_code == 200
    assert "Hạn mức &amp; Lịch hàng tuần" in vi.text
    assert f'value="{sched.quota_weekday_min}"' in vi.text
    assert f'value="{sched.quota_weekend_min}"' in vi.text
    assert f'value="{sched.weekday_b64}"' in vi.text
    assert "Con sẽ thấy thay đổi này trong nhật ký." in vi.text
    # Exactly 7 * 48 = 336 grid cells rendered
    cells = re.findall(r'data-cell="(\d+)-(\d+)"[^>]*aria-pressed="(true|false)"', vi.text)
    assert len(cells) == 336
    cell_map = {(int(d), int(s)): (p == "true") for d, s, p in cells}
    expected = Schedule.from_b64(sched.weekday_b64)
    assert cell_map[(0, 0)] is expected.is_open(0, 0) is False
    assert cell_map[(0, 24)] is expected.is_open(0, 24) is True

    en = client.get("/web/demo/schedule?lang=en")
    assert en.status_code == 200
    assert "Daily quota &amp; weekly schedule" in en.text
    assert "Your child will see this change in the log." in en.text
    assert "/web/static/dashboard.css" in en.text
    assert "/web/static/schedule_grid.js" in en.text


def test_f1_2_schedule_post_requires_csrf_and_validates_b64() -> None:
    page = client.get("/web/demo/schedule?lang=en")
    csrf = _extract_csrf(page.text)
    night_b64 = Schedule.night_lock().to_b64()

    # Missing CSRF -> 403
    no_csrf = client.post(
        "/web/demo/schedule?lang=en",
        data={
            "quota_weekday_min": "90",
            "quota_weekend_min": "150",
            "weekday_b64": night_b64,
            "weekend_b64": night_b64,
        },
    )
    assert no_csrf.status_code == 403

    # Invalid base64 -> 422
    bad_b64 = client.post(
        "/web/demo/schedule?lang=en",
        headers={"X-CSRF-Token": csrf},
        data={
            "quota_weekday_min": "90",
            "quota_weekend_min": "150",
            "weekday_b64": "not-valid-base64",
            "weekend_b64": night_b64,
        },
    )
    assert bad_b64.status_code == 422

    # Out-of-range quota -> 422
    bad_quota = client.post(
        "/web/demo/schedule?lang=en",
        headers={"X-CSRF-Token": csrf},
        data={
            "quota_weekday_min": "1500",
            "quota_weekend_min": "150",
            "weekday_b64": night_b64,
            "weekend_b64": night_b64,
        },
    )
    assert bad_quota.status_code == 422

    # Valid CSRF + valid payload + category budget update -> 200 partial + toast
    ok = client.post(
        "/web/demo/schedule?lang=en",
        headers={"X-CSRF-Token": csrf},
        data={
            "quota_weekday_min": "75",
            "quota_weekend_min": "120",
            "weekday_b64": night_b64,
            "weekend_b64": night_b64,
            "budget_games": "30",
        },
    )
    assert ok.status_code == 200
    assert "Saved daily quota and schedule." in ok.text
    assert 'value="75"' in ok.text and 'value="120"' in ok.text
    assert 'name="budget_games"' in ok.text and 'value="30"' in ok.text
    assert f'value="{night_b64}"' in ok.text


def test_f1_1_static_route_blocks_path_traversal() -> None:
    css = client.get("/web/static/dashboard.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]

    js = client.get("/web/static/schedule_grid.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]

    traversal = client.get("/web/static/..%2Fviewmodels.py")
    assert traversal.status_code == 404
