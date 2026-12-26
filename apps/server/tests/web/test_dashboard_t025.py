"""Owner: SV-UI · Task: T-025 — Dashboard base, login, quota form, and 7x48 schedule grid (F1.1, F1.2, F6.2, NT5)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_core.domain.schedule import Schedule
from ogk_server.auth.presession import PreSessionCsrf
from ogk_server.main import create_app
from ogk_server.web.viewmodels import load_schedule

with pytest.MonkeyPatch.context() as _env:
    _env.setenv("OGK_ENV", "dev")  # the demo routes exist only in dev (T-104)
    app = create_app()


class _TestClock:
    def monotonic(self) -> float:
        return 1000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web" / "templates"
STATIC_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web" / "static"

client = TestClient(app)


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert m is not None, "Missing csrf-token meta tag"
    return m.group(1)


def _extract_cells(html: str) -> dict[tuple[int, int], bool]:
    cells = re.findall(r'data-day="(\d+)"\s+data-slot="(\d+)"\s+aria-pressed="(true|false)"', html)
    return {(int(d), int(s)): (p == "true") for d, s, p in cells}


def test_f1_1_templates_no_safe_and_no_external_cdn() -> None:
    html_files = list(TEMPLATES_DIR.glob("*.html"))
    assert len(html_files) >= 5
    for path in html_files:
        text = path.read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, f"Forbidden |safe in {path.name}"
        assert "http://" not in text and "https://" not in text, f"External URL/CDN in {path.name}"
    static_files = list(STATIC_DIR.glob("*.css")) + list(STATIC_DIR.glob("*.js"))
    assert len(static_files) >= 3
    for path in static_files:
        text = path.read_text(encoding="utf-8")
        assert "http://" not in text and "https://" not in text, f"External URL/CDN in {path.name}"


def test_f5_real_login_page_renders_html_with_presession_csrf_and_no_store() -> None:
    app.state.presession = PreSessionCsrf(_TestClock())
    vi = client.get("/login?lang=vi")
    assert vi.status_code == 200
    assert "text/html" in vi.headers["content-type"]
    assert vi.headers["cache-control"] == "no-store"
    assert "__Host-ogk_pre=" in vi.headers["set-cookie"]
    assert _extract_csrf(vi.text).count(".") == 1
    assert "<h1>Đăng nhập</h1>" in vi.text
    assert 'action="/api/v1/auth/login"' in vi.text
    assert 'data-api-login="1"' in vi.text
    assert "/web/static/login.js" in vi.text

    en = client.get("/login?lang=en")
    assert en.status_code == 200
    assert "<h1>Sign in</h1>" in en.text
    assert "Invalid email or password." in en.text


def test_f1_1_login_page_renders_vi_en_totp_and_errors() -> None:
    vi = client.get("/web/demo/login?lang=vi")
    assert vi.status_code == 200
    assert "<h1>Đăng nhập</h1>" in vi.text
    assert 'href="/forgot-password"' not in vi.text and 'href="/register"' not in vi.text
    assert 'name="email"' in vi.text and 'name="password"' in vi.text
    assert 'name="code"' not in vi.text
    csrf = _extract_csrf(vi.text)

    en = client.get("/web/demo/login?lang=en&error=invalid_credentials&totp=1&locked_until=2026-10-27T21:05:00%2B00:00")
    assert en.status_code == 200
    assert "<h1>Enter your verification code</h1>" in en.text
    assert 'href="/forgot-password"' not in en.text and 'href="/register"' not in en.text
    assert "Invalid email or password." in en.text
    assert 'name="code"' in en.text
    assert 'name="email"' not in en.text
    assert "Account temporarily locked until" in en.text and "PM" in en.text

    # Non-ISO locked_until spoofing attempt is silently ignored
    spoof = client.get("/web/demo/login?lang=en&locked_until=Call+fake+support+555-0199")
    assert spoof.status_code == 200
    assert "fake support" not in spoof.text

    # Unknown error code falls back safely without leaking raw HTML
    xss = client.get("/web/demo/login?lang=en&error=<script>alert(1)</script>")
    assert xss.status_code == 200
    assert "<script>alert(1)</script>" not in xss.text
    assert "Invalid email or password." in xss.text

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
    assert "data-cell=" not in vi.text
    # Roving tabindex: exactly 1 cell has tabindex="0" and 335 cells have tabindex="-1"
    assert vi.text.count('tabindex="0"') == 1
    assert vi.text.count('tabindex="-1"') == 335
    # Exactly 7 * 48 = 336 grid cells rendered
    cell_map = _extract_cells(vi.text)
    assert len(cell_map) == 336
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
    open_all_b64 = Schedule.all_open().to_b64()

    # Missing CSRF -> 403
    no_csrf = client.post(
        "/web/demo/schedule?lang=en",
        data={
            "quota_weekday_min": "90",
            "quota_weekend_min": "150",
            "weekday_b64": night_b64,
            "weekend_b64": open_all_b64,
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
            "weekend_b64": open_all_b64,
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
            "weekend_b64": open_all_b64,
        },
    )
    assert bad_quota.status_code == 422

    # Valid CSRF + distinct weekday vs weekend grids + category budget update -> 200 partial + toast
    ok = client.post(
        "/web/demo/schedule?lang=en",
        headers={"X-CSRF-Token": csrf},
        data={
            "quota_weekday_min": "75",
            "quota_weekend_min": "120",
            "weekday_b64": night_b64,
            "weekend_b64": open_all_b64,
            "budget_games": "30",
        },
    )
    assert ok.status_code == 200
    assert "Saved daily quota and schedule." in ok.text
    assert 'value="75"' in ok.text and 'value="120"' in ok.text
    assert 'name="budget_games"' in ok.text and 'value="30"' in ok.text
    assert f'value="{night_b64}"' in ok.text
    assert f'value="{open_all_b64}"' in ok.text
    # Weekday row 0 slot 0 is closed (night_lock), while weekend rows 5 & 6 slot 0 are open (open_all)
    cells = _extract_cells(ok.text)
    assert cells[(0, 0)] is False
    assert cells[(5, 0)] is True
    assert cells[(6, 0)] is True


def test_f1_1_static_route_blocks_path_traversal() -> None:
    css = client.get("/web/static/dashboard.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]

    js = client.get("/web/static/schedule_grid.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]

    login_js = client.get("/web/static/login.js")
    assert login_js.status_code == 200 and "javascript" in login_js.headers["content-type"]

    traversal = client.get("/web/static/..%2Fviewmodels.py")
    assert traversal.status_code == 404
