"""Owner: SV-UI — every fake message can be translated in both VI and EN."""

from ogk_core.i18n.translator import Translator, render_decision
from ogk_core.protocol import ipc
from tray.fake_bridge import demo_script


def test_demo_script_messages_are_valid_and_translatable():
    msgs = list(demo_script())
    assert any(isinstance(m, ipc.LockNow) for m in msgs)
    approved_idx = next(i for i, m in enumerate(msgs) if isinstance(m, ipc.RequestUpdate) and m.status == "approved")
    assert any(isinstance(m, ipc.StatusUpdate) and m.phase == "ACTIVE" for m in msgs[approved_idx + 1 :])
    for m in msgs:
        raw = ipc.frame(m)
        assert ipc.parse_from_service(raw[4:]) == m
        d = getattr(m, "decision", None)
        if d is not None and d.kind in ("app", "domain"):
            for loc in ("vi", "en"):
                tr = Translator(locale=loc)
                title, _body = render_decision(tr, d.model_dump())
                assert d.subject in title and not tr.missing, (loc, tr.missing)
