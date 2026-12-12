"""Drive offline time with the fake clock so a week passes without waiting.

Owner: SV-Client · Task: T-010
"""

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.service.bus_messages import OfflineModeChanged, ServerContact
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.offline import NORMAL_RULES, EffectiveRules
from structlog.testing import capture_logs

from apps.agent.tests.modules.test_policy_engine import EngineSetup, policy_body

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
        expires = setup.clock.wall() + timedelta(days=7)
        await setup.receive(setup.envelope(expires_at=expires.isoformat()))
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
        await setup.bus.publish(ServerContact(setup.clock.wall()))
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


@pytest.mark.parametrize("seconds_older", [0, 1])
async def test_f4_6_stale_contact_ignored(tmp_path: Path, seconds_older: int) -> None:
    """An older or equal server timestamp must not reset the offline timer or postpone degraded mode."""
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        contact_time = setup.clock.wall()
        await setup.bus.publish(ServerContact(contact_time))
        setup.clock.advance(7 * DAY)
        await setup.bus.publish(ServerContact(contact_time - timedelta(seconds=seconds_older)))
        setup.clock.advance(1)
        await setup.engine.refresh_offline()

        assert setup.engine.effective_rules() == DEGRADED
        assert setup.engine.offline_mode == "degraded_safe"
        assert modes == ["degraded_safe"]


@pytest.mark.parametrize("sync_first", [False, True])
async def test_f4_7_forward_clock_heartbeat_restores_full_policy(tmp_path: Path, sync_first: bool) -> None:
    server_time = FakeClock().wall()
    setup = EngineSetup(tmp_path / "policy.json", start=server_time + timedelta(days=9))
    expires = server_time + timedelta(days=1)
    async with setup.running():
        await setup.receive(setup.envelope(**policy_body(expires)))
        assert setup.engine.effective_rules() == DEGRADED

        if sync_first:
            setup.ctx.trusted_time.sync(server_time)
        await setup.bus.publish(ServerContact(server_time))
        assert setup.engine.effective_rules() == NORMAL_RULES
        if not sync_first:
            setup.ctx.trusted_time.sync(server_time)

        setup.clock.advance(2 * DAY)
        await setup.bus.publish(ServerContact(server_time + timedelta(days=2)))
        setup.ctx.trusted_time.sync(server_time + timedelta(days=2))
        setup.clock.advance(7 * DAY)
        await setup.engine.refresh_offline()
        assert setup.engine.effective_rules() == NORMAL_RULES
        setup.clock.advance(1)
        await setup.engine.refresh_offline()
        assert setup.engine.effective_rules() == DEGRADED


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


async def test_restart_announces_degraded_mode_again(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json", standalone=True)
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        setup.clock.advance(8 * DAY)
        await setup.engine.refresh_offline()
        assert setup.engine.effective_rules() == DEGRADED

    async with setup.running():
        assert setup.engine.effective_rules() == DEGRADED
        assert modes == ["degraded_safe", "degraded_safe"]


async def test_naive_server_contact_keeps_last_trusted_contact(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    modes = record_modes(setup.bus)
    async with setup.running():
        await setup.receive(setup.envelope())
        await setup.bus.publish(ServerContact(setup.clock.wall()))
        with capture_logs() as logs:
            await setup.bus.publish(ServerContact(setup.clock.wall().replace(tzinfo=None)))
        setup.clock.advance(8 * DAY)
        await setup.engine.refresh_offline()

        assert [entry["event"] for entry in logs] == ["contact_ignored"]
        assert modes == ["degraded_safe"]


async def test_policy_expired_flag_uses_trusted_time_and_skips_fallback(tmp_path: Path) -> None:
    setup = EngineSetup(tmp_path / "policy.json")
    async with setup.running():
        setup.clock.advance(365 * 110 * DAY)
        assert setup.engine.flags() == frozenset({"policy_invalid"})
        await setup.receive(setup.envelope())
        assert setup.engine.flags() == frozenset()
        setup.clock.advance(1)
        assert setup.engine.flags() == frozenset({"policy_expired"})
