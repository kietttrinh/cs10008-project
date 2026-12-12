"""Owner: SV-UI · Task: T-016 — local tray preferences (F6.3, F6.7)."""

from tray.prefs import PrefsStore, initial_locale


def test_f6_3_prefs_roundtrip(tmp_path):
    store = PrefsStore(tmp_path / "OGK" / "prefs.json")
    assert store.load_locale() is None
    store.save_locale("en")
    assert PrefsStore(store.path).load_locale() == "en"


def test_f6_3_corrupt_prefs_returns_none(tmp_path):
    f = tmp_path / "prefs.json"
    f.write_text("{not json", encoding="utf-8")
    assert PrefsStore(f).load_locale() is None
    f.write_text('{"locale": "fr"}', encoding="utf-8")
    assert PrefsStore(f).load_locale() is None


def test_f6_7_initial_locale_priority(tmp_path):
    store = PrefsStore(tmp_path / "prefs.json")
    assert initial_locale(store, lambda: None) == "vi"
    assert initial_locale(store, lambda: "en_US") == "en"
    assert initial_locale(store, lambda: "fr_FR") == "vi"
    store.save_locale("vi")
    assert initial_locale(store, lambda: "en_US") == "vi"


def test_f6_3_save_locale_handles_os_error(tmp_path):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    store = PrefsStore(blocker / "prefs.json")
    store.save_locale("en")  # must not raise OSError out of a Qt slot
    assert store.load_locale() is None
