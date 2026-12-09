"""Owner: SV-Client — F2.3 (Module base, T-005)."""

import dataclasses
from pathlib import Path

import pytest
from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime


def make_ctx(tmp_path: Path) -> AgentContext:
    clock = FakeClock()
    return AgentContext(clock=clock, trusted_time=TrustedTime(clock), data_dir=tmp_path)


class Minimal(Module):
    """The smallest legal module: only the two abstract methods."""

    name = "minimal"

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None


def test_f2_3_module_base_contract_is_abstract() -> None:
    # A module that forgets start/stop must fail at construction, not at runtime.
    with pytest.raises(TypeError):
        Module(EventBus(), None)  # type: ignore[abstract, arg-type]

    class OnlyStart(Module):
        name = "only_start"

        async def start(self) -> None:
            return None

    with pytest.raises(TypeError):
        OnlyStart(EventBus(), None)  # type: ignore[abstract, arg-type]


async def test_f2_3_module_base_contract_default_health_is_ok(tmp_path: Path) -> None:
    mod = Minimal(EventBus(), make_ctx(tmp_path))
    await mod.start()
    report = await mod.health()
    assert report == HealthReport(ok=True)
    assert report.code == "ok"
    assert report.detail == ""
    await mod.stop()
    await mod.stop()  # stop must be safe to repeat


def test_f2_3_module_base_contract_constructor_stores_bus_and_ctx(tmp_path: Path) -> None:
    bus, ctx = EventBus(), make_ctx(tmp_path)
    mod = Minimal(bus, ctx)
    assert mod.bus is bus
    assert mod.ctx is ctx
    assert Minimal.name == "minimal"


def test_f2_3_module_base_contract_value_objects_are_immutable(tmp_path: Path) -> None:
    report = HealthReport(ok=False, code="not_serving", detail="udp4")
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.ok = True  # type: ignore[misc]
    ctx = make_ctx(tmp_path)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.data_dir = tmp_path / "other"  # type: ignore[misc]
