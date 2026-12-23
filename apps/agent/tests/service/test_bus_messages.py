"""The shared event list: immutable, unique, and free of fields that would break the privacy rules.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import dataclasses
import inspect

import pytest
from ogk_agent.service import bus_messages
from ogk_agent.service.event_bus import EventBus

EVENT_CLASSES = [
    cls
    for _, cls in inspect.getmembers(bus_messages, inspect.isclass)
    if cls.__module__ == bus_messages.__name__ and dataclasses.is_dataclass(cls)
]

# NT2: the agent must never keep a window title, a file path or a full URL in anything it passes around.
FORBIDDEN_FIELD_WORDS = ("title", "path", "url", "text", "content", "message", "body_text")


def test_the_list_is_not_empty_and_covers_the_main_flows() -> None:
    names = {cls.__name__ for cls in EVENT_CLASSES}
    assert {"PolicyReceived", "PolicyActivated", "PolicyRejected", "OfflineModeChanged"} <= names
    assert {"SessionChanged", "PowerEvent", "TrayConnected", "TrayLost", "UserInput"} <= names
    assert {"ForegroundReported", "ForegroundChanged"} <= names
    assert {"QuotaWarning", "GraceStarted", "LockRequested", "BudgetsChanged"} <= names
    assert {"AppBlocked", "DomainBlocked", "CommandReceived", "StatusChanged"} <= names
    assert {"ChildRequested", "RequestAnswered"} <= names  # the child asks (NT3) and the service answers the tray


@pytest.mark.parametrize("cls", EVENT_CLASSES, ids=lambda c: c.__name__)
def test_every_event_is_frozen_so_one_handler_cannot_change_what_the_next_one_sees(cls: type) -> None:
    params = cls.__dataclass_params__  # type: ignore[attr-defined]
    assert params.frozen, f"{cls.__name__} must be frozen"


@pytest.mark.parametrize("cls", EVENT_CLASSES, ids=lambda c: c.__name__)
def test_nt2_no_event_field_can_hold_a_title_path_or_url(cls: type) -> None:
    for field in dataclasses.fields(cls):
        lowered = field.name.lower()
        assert not any(word in lowered for word in FORBIDDEN_FIELD_WORDS), f"{cls.__name__}.{field.name}"


def test_assignment_to_a_published_event_is_refused() -> None:
    event = bus_messages.QuotaWarning(minutes_left=5)
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.minutes_left = 99  # type: ignore[misc]


async def test_an_event_travels_through_the_bus_by_its_type() -> None:
    bus = EventBus()
    seen: list[bus_messages.LockRequested] = []

    async def handler(event: bus_messages.LockRequested) -> None:
        seen.append(event)

    bus.subscribe(bus_messages.LockRequested, handler)
    await bus.publish(bus_messages.LockRequested(reason_code="quota_exhausted", set_by="Mom"))
    await bus.publish(bus_messages.QuotaWarning(minutes_left=1))  # other types must not reach the handler
    assert seen == [bus_messages.LockRequested(reason_code="quota_exhausted", set_by="Mom")]
