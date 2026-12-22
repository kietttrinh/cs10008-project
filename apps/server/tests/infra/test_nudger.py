"""``HubPolicyNudger``: one signed ``refresh_policy`` per connected PC, merged per child (spec T-044 D3).

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.nudger import NUDGE_WINDOW_SEC, HubPolicyNudger
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.settings import SigningKey

CHILD, OTHER_CHILD = uuid.uuid4(), uuid.uuid4()
PC_A, PC_B, PC_C = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()


class FakeHub:
    def __init__(self, connected: dict[uuid.UUID, list[uuid.UUID]]) -> None:
        self.connected = connected  # child → devices
        self.pushed: list[tuple[uuid.UUID, SignedEnvelope]] = []

    def devices_of(self, child_id: uuid.UUID) -> list[uuid.UUID]:
        return list(self.connected.get(child_id, []))

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.pushed.append((device_id, envelope))
        return True


class Timers:
    """A ``sleep`` the test releases by hand, so the 15 s window needs no real waiting."""

    def __init__(self, clock: FixedClock) -> None:
        self._clock = clock
        self.requested: list[float] = []
        self._gates: list[asyncio.Event] = []

    async def sleep(self, seconds: float) -> None:
        self.requested.append(seconds)
        gate = asyncio.Event()
        self._gates.append(gate)
        await gate.wait()

    def fire(self) -> None:
        for gate in self._gates:
            gate.set()
        self._gates.clear()


def timedelta_secs(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


def _build(connected: dict[uuid.UUID, list[uuid.UUID]]) -> tuple[HubPolicyNudger, FakeHub, FixedClock, Timers]:
    clock = FixedClock(datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC))
    hub, timers = FakeHub(connected), Timers(clock)
    signer = CommandSigner(
        Ed25519PolicySigner(SigningKey("srv-test", Ed25519PrivateKey.generate())), AesGcmFieldCipher(os.urandom(32))
    )
    return HubPolicyNudger(hub, signer, clock, sleep=timers.sleep), hub, clock, timers  # type: ignore[arg-type]


async def test_f4_2_nudge_goes_to_every_connected_pc_of_the_child() -> None:
    nudger, hub, _, _ = _build({CHILD: [PC_A, PC_B], OTHER_CHILD: [PC_C]})
    await nudger.policy_published(CHILD, 7)
    assert sorted(device for device, _ in hub.pushed) == sorted([PC_A, PC_B])
    for device, envelope in hub.pushed:
        body = envelope.body
        assert (body["kind"], body["device_id"], body["child_id"], body["args"]) == (
            "refresh_policy", str(device), str(CHILD), {},
        )  # fmt: skip
        assert "actor_display" not in body  # a system command
    assert len({e.body["cmd_id"] for _, e in hub.pushed}) == 2


async def test_f4_2_nudge_with_nobody_connected_is_a_no_op() -> None:
    nudger, hub, _, _ = _build({})
    await nudger.policy_published(CHILD, 7)
    assert hub.pushed == []


async def test_f4_2_nudge_coalesced_per_child() -> None:
    nudger, hub, clock, timers = _build({CHILD: [PC_A]})
    await nudger.policy_published(CHILD, 1)  # at once
    assert len(hub.pushed) == 1
    clock.advance(timedelta_secs(2))
    await nudger.policy_published(CHILD, 2)  # inside the window: scheduled, not sent
    clock.advance(timedelta_secs(3))
    await nudger.policy_published(CHILD, 3)  # merged into the scheduled one
    await asyncio.sleep(0)  # let the waiting task start its timer
    assert len(hub.pushed) == 1
    assert len(timers.requested) == 1 and 9 < timers.requested[0] <= NUDGE_WINDOW_SEC  # the rest of the window
    timers.fire()
    await asyncio.sleep(0.01)
    assert len(hub.pushed) == 2  # three publishes, two nudges


async def test_f4_2_nudge_window_is_per_child() -> None:
    nudger, hub, _, _ = _build({CHILD: [PC_A], OTHER_CHILD: [PC_C]})
    await nudger.policy_published(CHILD, 1)
    await nudger.policy_published(OTHER_CHILD, 1)
    assert [d for d, _ in hub.pushed] == [PC_A, PC_C]


async def test_f4_2_nudge_after_the_window_goes_at_once() -> None:
    nudger, hub, clock, _ = _build({CHILD: [PC_A]})
    await nudger.policy_published(CHILD, 1)
    clock.advance(timedelta_secs(NUDGE_WINDOW_SEC))
    await nudger.policy_published(CHILD, 2)
    assert len(hub.pushed) == 2


async def test_f4_2_nudge_scheduled_one_asks_the_hub_at_send_time() -> None:
    """A PC that connected during the wait still gets the merged nudge; one that left does not."""
    nudger, hub, clock, timers = _build({CHILD: [PC_A]})
    await nudger.policy_published(CHILD, 1)
    clock.advance(timedelta_secs(1))
    await nudger.policy_published(CHILD, 2)
    hub.connected[CHILD] = [PC_B]
    await asyncio.sleep(0)
    timers.fire()
    await asyncio.sleep(0.01)
    assert [d for d, _ in hub.pushed] == [PC_A, PC_B]


async def test_f4_2_nudge_swallows_errors() -> None:
    nudger, hub, _, _ = _build({CHILD: [PC_A]})

    def boom(_device: uuid.UUID, _envelope: SignedEnvelope) -> bool:
        raise RuntimeError("hub exploded")

    hub.push = boom  # type: ignore[method-assign]
    await nudger.policy_published(CHILD, 1)  # does not raise: the policy is committed, the heartbeat delivers


async def test_f4_2_nudger_close_cancels_the_waiting_one() -> None:
    nudger, hub, clock, timers = _build({CHILD: [PC_A]})
    await nudger.policy_published(CHILD, 1)
    clock.advance(timedelta_secs(1))
    await nudger.policy_published(CHILD, 2)
    await asyncio.sleep(0)
    await nudger.aclose()
    timers.fire()
    await asyncio.sleep(0.01)
    assert len(hub.pushed) == 1
