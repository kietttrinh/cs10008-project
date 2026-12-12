"""Abstract Module class: start(), stop(), health(). See docs/02 §4.3.

Every agent module (DnsGuard, AppGuard, ...) implements this small contract so the
future Supervisor can start, stop and health-check all of them the same way, and
one crashed module does not take the others down.

Owner: SV-Client · Task: T-005
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from ogk_core.domain.clock import Clock, TrustedTime

from ogk_agent.service.event_bus import EventBus


@dataclass(frozen=True, slots=True)
class HealthReport:
    """Answer to "is this module really working?".

    `code` is a short machine code (never a translated sentence: the i18n rule says
    only codes travel between layers). `detail` is machine-readable too and must
    never hold a domain, a path or any personal data.

    Owner: SV-Client · Task: T-005
    """

    ok: bool
    code: str = "ok"
    detail: str = ""


@dataclass(frozen=True, slots=True)
class AgentContext:
    """Shared, read-only things every module may need.

    It is frozen so a module cannot swap the clock for another module by accident.
    It is deliberately small and grows only when a task really needs more.

    Owner: SV-Client · Task: T-005
    """

    clock: Clock
    trusted_time: TrustedTime
    data_dir: Path  # %ProgramData%\OGK in production, a temp dir in tests


class Module(ABC):
    """Base class of every agent module.

    The constructor takes its dependencies (dependency injection) instead of
    creating them, so tests can pass fakes.

    Owner: SV-Client · Task: T-005
    """

    name: ClassVar[str]

    def __init__(self, bus: EventBus, ctx: AgentContext) -> None:
        self.bus = bus
        self.ctx = ctx

    @abstractmethod
    async def start(self) -> None:
        """Open resources and begin working. Raise if that is impossible."""

    @abstractmethod
    async def stop(self) -> None:
        """Release everything. Must be idempotent and safe after a failed start,
        because a Supervisor restart always calls stop() first."""

    async def health(self) -> HealthReport:
        """Report real state. The default says "ok"; modules with listeners override it."""
        return HealthReport(ok=True)
