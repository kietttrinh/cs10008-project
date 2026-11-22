"""EventBus (Observer): agent modules communicate through events, never by calling each other directly.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

Handler = Callable[[Any], Awaitable[None]]


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[type, list[Handler]] = defaultdict(list)

    def subscribe(self, event_type: type, handler: Handler) -> None:
        self._subs[event_type].append(handler)

    async def publish(self, event: Any) -> None:
        for handler in list(self._subs[type(event)]):
            await handler(event)
