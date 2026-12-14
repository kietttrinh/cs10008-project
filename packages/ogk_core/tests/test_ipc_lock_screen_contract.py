"""Contract A, lock overlay messages (F1.1, NT4). Owner: SV-Client + SV-UI · Task: T-015."""

import pytest
from ogk_core.protocol import ipc
from pydantic import ValidationError

DECISION = ipc.DecisionView(kind="quota", subject="", reason_code="quota_exhausted", category="", set_by="Parent")


@pytest.mark.parametrize(
    ("message", "wire_type"),
    [
        (ipc.ShowLockScreen(generation=1, decision=DECISION), "lock_screen"),
        (ipc.ClearLockScreen(generation=0), "lock_clear"),
        (ipc.ClearLockScreen(generation=7), "lock_clear"),
    ],
)
def test_f1_1_lock_screen_messages_round_trip_to_the_tray(message: ipc.ServiceToTray, wire_type: str) -> None:
    raw = ipc.frame(message)
    assert ipc.read_length(raw[:4]) == len(raw) - 4
    parsed = ipc.parse_from_service(raw[4:])
    assert parsed == message
    assert parsed.type == wire_type


def test_f1_1_lock_shown_acknowledgement_round_trips_to_the_service() -> None:
    message = ipc.LockScreenShown(generation=3)
    assert ipc.parse_from_tray(ipc.frame(message)[4:]) == message
    assert message.type == "lock_shown"


def test_nt4_a_lock_screen_always_carries_its_explanation() -> None:
    with pytest.raises(ValidationError):
        ipc.parse_from_service(b'{"type":"lock_screen","generation":1}')


@pytest.mark.parametrize(
    "body",
    [
        b'{"type":"lock_shown"}',
        b'{"type":"lock_shown","generation":0}',
        b'{"type":"lock_shown","generation":1,"unlock":true}',
        b'{"type":"lock_clear","generation":1}',  # service-to-tray only: the tray cannot clear
        b'{"type":"lock_screen","generation":1}',
    ],
)
def test_nt1_the_tray_cannot_clear_or_forge_a_lock(body: bytes) -> None:
    with pytest.raises(ValidationError):
        ipc.parse_from_tray(body)


@pytest.mark.parametrize(
    "build",
    [
        lambda: ipc.ShowLockScreen(generation=0, decision=DECISION),
        lambda: ipc.ClearLockScreen(generation=-1),
        lambda: ipc.LockScreenShown(generation=0),
    ],
)
def test_f1_1_generations_out_of_range_are_refused(build: object) -> None:
    with pytest.raises(ValidationError):
        build()  # type: ignore[operator]


def test_nt1_the_tray_cannot_send_its_acknowledgement_as_a_service_message() -> None:
    with pytest.raises(ValidationError):
        ipc.parse_from_service(b'{"type":"lock_shown","generation":1}')
