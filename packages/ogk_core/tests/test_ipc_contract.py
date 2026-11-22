"""Contract A (tray ↔ service). Owner: SV-Client + SV-UI."""

import pytest
from ogk_core.protocol import ipc
from pydantic import ValidationError


def test_roundtrip_service_to_tray():
    msg = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain", subject="example-game.test", reason_code="category_blocked", category="games", set_by="Mẹ"
        )
    )
    raw = ipc.frame(msg)
    n = ipc.read_length(raw[:4])
    assert n == len(raw) - 4
    assert ipc.parse_from_service(raw[4:]) == msg


def test_tray_cannot_send_unlock_or_extra_fields():
    with pytest.raises(ValidationError):
        ipc.parse_from_tray(b'{"type": "unlock"}')  # the tray has no unlock command
    with pytest.raises(ValidationError):
        ipc.parse_from_tray(b'{"type": "input", "idle_sec": 3, "keys": "abc"}')  # extra field rejected


def test_foreground_only_exe_name_nt2():
    assert ipc.parse_from_tray(b'{"type": "foreground", "exe": "minecraft.exe"}').exe == "minecraft.exe"
    with pytest.raises(ValidationError):
        ipc.ForegroundApp(exe="C:\\Games\\minecraft.exe")  # never send the path
    with pytest.raises(ValidationError):
        ipc.ForegroundApp(exe="Minecraft - World 1")  # never send the window title


def test_frame_size_limit():
    with pytest.raises(ValueError):
        ipc.read_length((ipc.MAX_FRAME + 1).to_bytes(4, "big"))
