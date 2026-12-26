"""Owner: SV-UI · Task: T-058 — Content negotiation & partial HTML swap HTTP lab verification (L21)."""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient
from ogk_core.i18n.translator import Translator
from ogk_server.main import create_app
from ogk_server.web.viewmodels import load_schedule

with pytest.MonkeyPatch.context() as _env:
    _env.setenv("OGK_ENV", "dev")  # /web/demo/* routes exist only in dev (T-104)
    app = create_app()


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _vary_set(resp_headers: dict[str, str]) -> set[str]:
    return {tok.strip().lower() for tok in resp_headers.get("vary", "").split(",") if tok.strip()}


def test_f6_2_lab_content_negotiation_and_vary_headers() -> None:
    client = TestClient(app)

    en_resp = client.get("/web/demo/schedule", headers={"Accept-Language": "en-US,en;q=0.9,vi;q=0.8"})
    assert en_resp.status_code == 200
    assert en_resp.headers.get("content-language") == "en"
    assert {"accept-language", "cookie"} <= _vary_set(dict(en_resp.headers))
    assert "Daily quota" in en_resp.text

    vi_resp = client.get("/web/demo/schedule", headers={"Accept-Language": "vi,en;q=0.5"})
    assert vi_resp.status_code == 200
    assert vi_resp.headers.get("content-language") == "vi"
    assert {"accept-language", "cookie"} <= _vary_set(dict(vi_resp.headers))
    assert "Hạn mức" in vi_resp.text

    fallback_resp = client.get("/web/demo/schedule", headers={"Accept-Language": "fr-FR,fr;q=0.9,de;q=0.8"})
    assert fallback_resp.status_code == 200
    assert fallback_resp.headers.get("content-language") == "vi"
    assert {"accept-language", "cookie"} <= _vary_set(dict(fallback_resp.headers))


def test_f6_2_lab_locale_cookie_precedence_over_accept_language() -> None:
    client = TestClient(app)

    initial = client.get("/web/demo/schedule", headers={"Accept-Language": "vi"})
    assert initial.status_code == 200
    csrf = _extract_csrf(initial.text)

    # POST /web/prefs/locale requires valid CSRF token
    denied = client.post("/web/prefs/locale", data={"locale": "en", "next": "/web/demo/schedule"})
    assert denied.status_code == 403

    switched = client.post(
        "/web/prefs/locale",
        data={"locale": "en", "next": "/web/demo/schedule", "csrf_token": csrf},
        headers={"X-CSRF-Token": csrf},
        follow_redirects=False,
    )
    assert switched.status_code == 303
    assert switched.headers.get("content-language") == "en"
    set_cookie = switched.headers.get("set-cookie", "")
    assert "ogk_lang=en" in set_cookie and "HttpOnly" in set_cookie and "samesite=lax" in set_cookie.lower()

    # Cookie ogk_lang=en wins over Accept-Language: vi
    via_cookie = client.get("/web/demo/schedule", headers={"Accept-Language": "vi"})
    assert via_cookie.headers.get("content-language") == "en"

    # One-request ?lang=vi overrides cookie without overwriting it
    via_query = client.get("/web/demo/schedule?lang=vi", headers={"Accept-Language": "en"})
    assert via_query.headers.get("content-language") == "vi"
    still_cookie = client.get("/web/demo/schedule", headers={"Accept-Language": "vi"})
    assert still_cookie.headers.get("content-language") == "en"


def test_f6_1_lab_utf8_code_vs_vietnamese_sentence_bytes() -> None:
    wire_code = json.dumps({"reason_code": "budget_exhausted"}, separators=(",", ":")).encode("utf-8")
    tr_vi = Translator(locale="vi")
    tr_en = Translator(locale="en")
    vi_text = tr_vi.t("reason.budget_exhausted_no_minutes", category=tr_vi.t("category.games"), set_by="Bố mẹ")
    en_text = tr_en.t("reason.budget_exhausted_no_minutes", category=tr_en.t("category.games"), set_by="Parents")
    vi_sentence = vi_text.encode("utf-8")
    en_sentence = en_text.encode("utf-8")

    # Wire code is compact ASCII; Vietnamese UTF-8 sentence uses multi-byte diacritics (> len(str))
    assert len(wire_code) == 34
    assert len(vi_sentence) > len(vi_text)
    assert len(wire_code) < len(vi_sentence)
    assert len(en_sentence) > len(wire_code)
    assert not tr_vi.missing and not tr_en.missing


def test_f3_2_lab_htmx_partial_swap_and_csrf_rejection() -> None:
    client = TestClient(app)
    sched_vm = load_schedule()

    full_sched = client.get("/web/demo/schedule?lang=vi")
    assert full_sched.status_code == 200
    assert "<!DOCTYPE html>" in full_sched.text
    csrf = _extract_csrf(full_sched.text)

    base_sched_form = {
        "quota_weekday_min": "90",
        "quota_weekend_min": "120",
        "weekday_b64": sched_vm.weekday_b64,
        "weekend_b64": sched_vm.weekend_b64,
    }

    # Missing CSRF token is rejected with 403
    no_csrf = client.post("/web/demo/schedule", data=base_sched_form, headers={"HX-Request": "true"})
    assert no_csrf.status_code == 403

    # Demo POST returns only the inner HTML fragment (HTMX-style swap via fetch; server ignores HX-Request)
    partial_sched = client.post(
        "/web/demo/schedule?lang=vi",
        data={**base_sched_form, "csrf_token": csrf},
        headers={"X-CSRF-Token": csrf},
    )
    assert partial_sched.status_code == 200
    assert "<!DOCTYPE html>" not in partial_sched.text
    assert len(partial_sched.content) < len(full_sched.content)

    # Same for Rules demo page partial HTML swap
    full_rules = client.get("/web/demo/rules?lang=vi")
    assert full_rules.status_code == 200
    csrf_rules = _extract_csrf(full_rules.text)
    partial_rules = client.post(
        "/web/demo/rules?lang=vi",
        data={"rule_action": "safesearch", "level": "strict", "csrf_token": csrf_rules},
        headers={"X-CSRF-Token": csrf_rules},
    )
    assert partial_rules.status_code == 200
    assert "<!DOCTYPE html>" not in partial_rules.text
    assert len(partial_rules.content) < len(full_rules.content)
