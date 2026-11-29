"""Drive offline time with the fake clock so a week passes without waiting.

Owner: SV-Client · Task: T-010
"""

import asyncio
from pathlib import Path

from ogk_agent.service.bus_events import OfflineModeChanged, ServerContact
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules

from apps.agent.tests.modules.test_policy_engine import EngineSetup

DAY = 86400
DEGRADED = EffectiveRules("degraded_safe", content_filtering=True, quota_enforced=False, schedule_enforced="night_only")


def record_modes(bus: EventBus) -> list[str]:
    modes: list[str] = []

    async def record(event: OfflineModeChanged) -> None:
        modes.append(event.mode)

    bus.subscribe(OfflineModeChanged, record)
    return modes


async def test_f4_7_six_days_full_policy(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(6 * DAY)
        await setup.engine.refresh_offline()
        assert setup.engine.effective_rules() == NORMAL_RULES
        assert setup.engine.offline_mode == "normal"
        assert modes == []


async def test_f4_7_degraded_safe_after_7_days_publishes_once(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(7 * DAY)
        await setup.engine.refresh_offline()
        assert modes == []
        setup.clock.advance(1)
        await setup.engine.refresh_offline()
        await setup.engine.refresh_offline()
        assert setup.engine.effective_rules() == DEGRADED
        assert setup.engine.offline_mode == "degraded_safe"
        assert modes == ["degraded_safe"]


async def test_f4_7_contact_restores_normal(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(8 * DAY)
        await setup.engine.refresh_offline()
        await setup.bus.publish(ServerContact(setup.clock.wall()))
        assert setup.engine.effective_rules() == NORMAL_RULES
        assert setup.engine.offline_mode == "normal"
        assert modes == ["degraded_safe", "normal"]


async def test_f4_7_standalone_uses_expires_at_only(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json", standalone=True)
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(8 * DAY)
        await setup.bus.publish(ServerContact(setup.clock.wall()))
        assert setup.engine.effective_rules() == DEGRADED
        assert modes == ["degraded_safe"]


async def test_f4_7_ticker_publishes_without_manual_refresh(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json", interval=0.001)
    changed = asyncio.Event()
    modes = record_modes(setup.bus)

    async def wake_test(event: OfflineModeChanged) -> None:
        changed.set()

    setup.bus.subscribe(OfflineModeChanged, wake_test)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(8 * DAY)
        await asyncio.wait_for(changed.wait(), timeout=2)
        assert setup.engine.effective_rules() == DEGRADED
        assert modes == ["degraded_safe"]


async def test_f4_7_safe_default_stays_normal(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        setup.clock.advance(365 * DAY)
        await setup.engine.refresh_offline()
        assert setup.version() == 0
        assert setup.engine.effective_rules() == NORMAL_RULES
        assert modes == []
