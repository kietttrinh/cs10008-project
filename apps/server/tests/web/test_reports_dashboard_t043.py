"""Owner: SV-UI · Task: T-043 — Dashboard Today & 7-day reports tests (F3.2, F6.1, F6.5, NT3)."""

from __future__ import annotations

import json
import re
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from ogk_core.i18n.translator import Translator
from ogk_server.main import create_app
from ogk_server.web.report_presenter import (
    build_day_strip,
    build_week_strip,
    present_today,
    present_week,
    resolve_report_date,
    shift_week_to_start,
    week_bounds_sun_sat,
)
from ogk_server.web.viewmodels import ChildTodayVM, DeviceVM, RequestVM, load_week

with pytest.MonkeyPatch.context() as _env:
    _env.setenv("OGK_ENV", "dev")  # the demo routes exist only in dev (T-104)
    app = create_app()


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


@pytest.mark.parametrize(
    ("used_sec", "quota_sec", "pct", "text"),
    [
        (600, 0, 100, "10 / 0 min"),
        (0, 0, 0, "0 / 0 min"),
        (600, None, 0, "No daily limit set"),
        (600, 1200, 50, "10 / 20 min"),
    ],
)
def test_f1_1_zero_quota_bar(used_sec: int, quota_sec: int | None, pct: int, text: str) -> None:
    """A quota of 0 is the strictest limit: any use fills the bar (T-112 D1)."""
    disp = present_today(ChildTodayVM("c1", "An", used_sec, quota_sec), Translator(locale="en"))
    assert (disp.quota_pct, disp.quota_text) == (pct, text)


def test_f3_2_report_presenter_handles_no_quota_and_bad_ts() -> None:
    tr = Translator(locale="en")
    vm = ChildTodayVM(
        child_id="c1",
        name="An",
        used_sec=600,
        quota_sec=None,
        blocked_count=0,
        pending_requests=[
            RequestVM(
                id="r1",
                kind="wrong_block",
                subject="study.example",
                minutes=None,
                reason=None,
                created_at="not-a-timestamp",
                status="pending",
            )
        ],
        devices=[DeviceVM(id="d1", hostname="PC-1", online=False, last_seen="0001-01-01T00:00:00+05:00")],
    )
    disp = present_today(vm, tr)
    assert disp.quota_pct == 0
    assert disp.quota_text == "No daily limit set"
    assert disp.requests[0].summary_text == "Reported wrong block: study.example"
    assert disp.requests[0].created_text == "not-a-timestamp"
    assert disp.devices[0].online is False


def test_f3_2_report_presenter_builds_week_chart_payload_vi_en() -> None:
    week = load_week()
    vi = present_week(week, Translator(locale="vi"))
    en = present_week(week, Translator(locale="en"))

    vi_days = json.loads(vi.days_chart_json)
    en_cats = json.loads(en.categories_chart_json)
    assert len(vi_days["labels"]) == 7 and len(vi_days["values"]) == 7
    assert "Learning" in en_cats["labels"]
    assert vi.total_text != en.total_text


def test_f3_2_today_page_renders_kpis_top10_devices_and_requests_vi_en() -> None:
    client = TestClient(app)
    vi = client.get("/web/demo/today?lang=vi")
    assert vi.status_code == 200
    assert vi.headers["content-language"] == "vi"
    assert "accept-language" in vi.headers["vary"].lower()
    assert "Tổng quan hôm nay — An" in vi.text
    assert "minecraft.exe" in vi.text and "olm.vn" in vi.text
    assert "Laptop của An" in vi.text
    assert "Xin thêm 15 phút" in vi.text

    en = client.get("/web/demo/today?lang=en")
    assert en.status_code == 200
    assert en.headers["content-language"] == "en"
    assert "Today&#39;s overview — An" in en.text or "Today's overview — An" in en.text
    assert "Top 10 apps today" in en.text
    assert "Top 10 websites today" in en.text
    assert "Asking for 15 extra min" in en.text


def test_f3_2_week_report_page_renders_charts_and_table_vi_en() -> None:
    client = TestClient(app)
    vi = client.get("/web/demo/report-week?lang=vi")
    assert vi.status_code == 200
    assert vi.headers["content-language"] == "vi"
    assert 'id="chart-week-days"' in vi.text
    assert 'id="chart-week-categories"' in vi.text
    assert "/web/static/reports_charts.js" in vi.text

    en = client.get("/web/demo/report-week?lang=en")
    assert en.status_code == 200
    assert en.headers["content-language"] == "en"
    assert "Weekly report — An" in en.text
    assert "Daily screen time (minutes)" in en.text
    assert "Time by category (minutes)" in en.text


def test_nt3_demo_request_post_requires_csrf_and_validates_decision() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/today?lang=en")
    csrf = _extract_csrf(page.text)

    no_csrf = client.post("/web/demo/requests/r1", data={"decision": "approve"})
    assert no_csrf.status_code == 403

    bad_decision = client.post(
        "/web/demo/requests/r1",
        headers={"X-CSRF-Token": csrf},
        data={"decision": "maybe"},
    )
    assert bad_decision.status_code == 422

    ok = client.post(
        "/web/demo/requests/r1?lang=en",
        headers={"X-CSRF-Token": csrf},
        data={"decision": "approve"},
    )
    assert ok.status_code == 200
    assert "Approved child&#39;s request." in ok.text or "Approved child's request." in ok.text
    assert "No pending requests." in ok.text


def test_f3_2_reports_js_asset_served() -> None:
    client = TestClient(app)
    resp = client.get("/web/static/reports_charts.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]


def test_f3_4_report_date_strip_and_sun_sat_weeks() -> None:
    anchor = date(2026, 12, 23)  # Wednesday
    chosen, min_day, max_day = resolve_report_date("2026-12-10", anchor)
    assert chosen == date(2026, 12, 10)
    assert min_day == anchor - timedelta(days=89)
    assert max_day == anchor
    assert resolve_report_date("2025-01-01", anchor)[0] == min_day
    assert resolve_report_date("2027-05-01", anchor)[0] == anchor
    assert resolve_report_date("not-a-date", anchor)[0] == anchor

    sun, sat = week_bounds_sun_sat(anchor)
    assert sun == date(2026, 12, 20) and sun.weekday() == 6  # Sunday
    assert sat == date(2026, 12, 26) and sat.weekday() == 5  # Saturday

    shifted = shift_week_to_start(load_week(), sun)
    assert shifted.days[0] == "2026-12-20" and shifted.days[-1] == "2026-12-26"

    tr_vi = Translator(locale="vi")
    days = build_day_strip(anchor, anchor, tr_vi)
    assert len(days) == 90 and days[-1].selected is True and days[-1].value == "2026-12-23"

    weeks = build_week_strip(sun, anchor, tr_vi)
    assert len(weeks) >= 13 and weeks[-1].selected is True
    assert weeks[-1].top_label.startswith("CN") and weeks[-1].sub_label.startswith("T7")

    client = TestClient(app)
    today_resp = client.get("/web/demo/today?day=2026-12-10&lang=vi")
    assert today_resp.status_code == 200
    assert "data-date-strip" in today_resp.text and 'id="report-content"' in today_resp.text

    week_resp = client.get("/web/demo/report-week?week=2026-12-13&lang=en")
    assert week_resp.status_code == 200
    assert "data-date-strip" in week_resp.text and "Sun 13/12" in week_resp.text and "Sat 19/12" in week_resp.text
    # Explicit ?lang=en without ogk_lang cookie is preserved on strip links and request form actions
    assert "&amp;lang=en" in week_resp.text
    en_today = client.get("/web/demo/today?lang=en")
    assert "&amp;lang=en" in en_today.text
    assert 'action="/web/demo/requests/r1?lang=en"' in en_today.text
