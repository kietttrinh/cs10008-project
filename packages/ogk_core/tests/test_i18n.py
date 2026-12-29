"""Owner: SV-UI — F6."""

import json
from datetime import UTC, datetime

from ogk_core.i18n.translator import LOCALES_DIR as LOC
from ogk_core.i18n.translator import Translator, negotiate, placeholders, render_decision


def test_f6_1_switch_language_at_runtime_notifies_listeners():
    tr = Translator(LOC, "vi")
    seen = []
    tr.on_change(seen.append)
    assert tr.t("tray.menu.more_time") == "Xin thêm giờ"
    tr.set_locale("en-US")
    assert seen == ["en"] and tr.t("tray.menu.more_time") == "Ask for more time"


def test_f6_2_plurals_follow_cldr():
    tr = Translator(LOC, "en")
    assert tr.t("warn.minutes_left", count=1) == "1 minute left for today."
    assert tr.t("warn.minutes_left", count=5) == "5 minutes left for today."
    assert tr.t("warn.minutes_left", count=1, locale="vi") == "Còn 1 phút nữa là hết giờ hôm nay."


def test_f6_3_block_reason_rendered_in_viewer_language():
    d = {
        "kind": "domain",
        "subject": "example-game.test",
        "reason_code": "budget_exhausted",
        "category": "games",
        "set_by": "Mẹ",
        "minutes": 45,
    }
    vi = render_decision(Translator(LOC, "vi"), d)
    en = render_decision(Translator(LOC, "en"), d)
    assert "Trò chơi" in vi[1] and "45 phút" in vi[1]
    assert en[1] == "Games has used all 45 minutes today. Rule set by Mẹ."


def test_f6_4_fallback_never_crashes():
    tr = Translator(LOC, "fr")  # unsupported → vi
    assert tr.locale == "vi"
    tr.catalogs["en"].messages.pop("grace.done")
    tr.set_locale("en")
    assert tr.t("grace.done") == "Con lưu bài xong rồi" and ("en", "grace.done") in tr.missing
    assert tr.t("no.such.key") == "no.such.key"


def test_f6_5_negotiation():
    assert negotiate("en-US,en;q=0.9,vi;q=0.8") == "en"
    assert negotiate("fr-FR,vi;q=0.5") == "vi"
    assert negotiate(None) == "vi"
    assert negotiate("vi", user_pref="en") == "en"  # the saved choice beats the header


def test_f6_6_locale_formatting():
    t = datetime(2026, 10, 27, 21, 5, tzinfo=UTC)
    assert Translator(LOC, "en").number(1234.5) == "1,234.5"
    assert Translator(LOC, "vi").number(1234.5) == "1.234,5"
    assert "PM" in Translator(LOC, "en").dt(t) and "PM" not in Translator(LOC, "vi").dt(t)


def test_f6_7_catalogs_have_same_keys_and_placeholders():
    vi = json.loads((LOC / "vi.json").read_text("utf-8"))
    en = json.loads((LOC / "en.json").read_text("utf-8"))
    assert vi.keys() == en.keys()

    def ph(v):
        return set().union(*(placeholders(x) for x in (v.values() if isinstance(v, dict) else [v])))

    for k in vi:
        assert ph(vi[k]) == ph(en[k]), k
