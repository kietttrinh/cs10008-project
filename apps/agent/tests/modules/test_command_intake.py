"""CommandIntake: a command runs at most once, is acknowledged, and nothing refused ever runs.

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.command_intake import MAX_COMMAND_BYTES, CommandIntake
from ogk_agent.modules.command_registry import bus_registry
from ogk_agent.modules.command_verifier import CommandVerifier
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import CommandReceived, PolicyActivated, UnlockGranted, UserInput
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.status import StatusWriter
from ogk_agent.store import seen_commands
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.seen_commands import SeenCommands
from ogk_agent.store.state_store import StateStore
from ogk_core.crypto.signing import sign
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.events import UsageEvent
from ogk_core.domain.offline import NORMAL_RULES
from ogk_core.domain.policy import Policy
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import SignedEnvelope
from structlog.testing import capture_logs

SK = Ed25519PrivateKey.generate()
KID = "srv-test"
DEVICE = "0192f0c4-7a1e-4c3b-9a55-1f2e3d4c5b6a"
CHILD = "0192f0c4-7a1e-4c3b-9a55-0000000000c1"


class Acks:
    """The injected acknowledgement port; it can be told to fail or to hang."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []
        self.attempts = 0
        self.failures = 0
        self.hang = False
        self.delivered = asyncio.Event()  # set once an acknowledgement went through

    async def __call__(self, cmd_id: str, result: str, code: str) -> None:
        self.attempts += 1
        if self.hang:
            await asyncio.Event().wait()
        if self.failures:
            self.failures -= 1
            raise ConnectionError("down")
        self.sent.append((cmd_id, result, code))
        self.delivered.set()


class Rig:
    """The real verifier, store, registry and bus; only the clock and the server are fakes."""

    def __init__(
        self,
        folder: Path,
        *,
        ack_timeout_s: float = 5.0,
        synced: bool = True,
        refusal: Callable[[str], str | None] | None = None,
        clear_outbox: Callable[[], None] | None = None,
    ) -> None:
        self.folder = folder
        self.clears = 0
        self.clear_outbox = clear_outbox or self._count_clear
        self.clock = FakeClock()
        self.ctx = AgentContext(self.clock, TrustedTime(self.clock), folder)
        if synced:
            self.ctx.trusted_time.sync(self.clock.wall())
        self.bus = EventBus()
        self.acks = Acks()
        self.refusal = refusal
        self.published: list[CommandReceived] = []
        self.bus.subscribe(CommandReceived, self._collect)
        self.intake = self.build(ack_timeout_s)

    def build(self, ack_timeout_s: float = 5.0) -> CommandIntake:
        """A new intake over the same files, as after a service restart."""
        self.seen = SeenCommands(self.folder / "seen_commands.json", self.ctx.trusted_time.now)
        registry = bus_registry(self.bus, clear_outbox=self.clear_outbox)
        verifier = CommandVerifier(
            {KID: SK.public_key()},
            device_id=DEVICE,
            trusted_time=self.ctx.trusted_time,
            seen=self.seen,
            knows_kind=registry.knows,
        )
        kwargs: dict[str, Any] = {} if self.refusal is None else {"refusal": self.refusal}
        return CommandIntake(
            verifier=verifier,
            seen=self.seen,
            registry=registry,
            acknowledge=self.acks,
            ack_timeout_s=ack_timeout_s,
            **kwargs,
        )

    async def flush_acks(self) -> None:
        """Wait for any background acknowledgement tasks that are currently running."""
        while self.intake._pending_acks:
            await asyncio.wait(set(self.intake._pending_acks))

    async def _collect(self, event: CommandReceived) -> None:
        self.published.append(event)

    def _count_clear(self) -> None:
        self.clears += 1

    def command(self, kind: str = "lock", args: dict[str, int] | None = None, **changes: Any) -> SignedEnvelope:
        now = self.ctx.trusted_time.now()
        body = {
            "cmd_id": str(uuid4()),
            "device_id": DEVICE,
            "child_id": CHILD,  # required for lock/unlock/add_minutes (review #123)
            "kind": kind,
            "args": args or {},
            "issued_at": now.isoformat(),
            "not_after": (now + timedelta(minutes=5)).isoformat(),
            **changes,
        }
        return sign(SK, body, KID)


@pytest.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    built = Rig(tmp_path)
    yield built
    await built.intake.drain(0)


def _cmd_id(command: SignedEnvelope) -> str:
    return str(command.body["cmd_id"])


def _rejections(logs: list[Any]) -> list[str]:
    return [entry["code"] for entry in logs if entry["event"] == "command_rejected"]


async def test_f4_2_command_bad_sig_ignored(rig: Rig) -> None:
    command = rig.command()
    command.body["kind"] = "unlock"
    with capture_logs() as logs:
        await rig.intake.handle(command)
    assert (rig.published, rig.acks.sent, _rejections(logs)) == ([], [], ["bad_signature"])


def _deeply_nested() -> list[Any]:
    nested: list[Any] = []
    for _ in range(100_000):
        nested = [nested]
    return nested


@pytest.mark.parametrize(
    "make_value",
    [lambda: "\ud800", object, _deeply_nested],
    ids=["lone_surrogate", "unknown_type", "deep_nesting"],
)
async def test_f4_2_unserialisable_envelope_ignored(rig: Rig, make_value: Callable[[], object]) -> None:
    hostile = SignedEnvelope(body={"x": make_value()}, kid=KID, sig="x")
    with capture_logs() as logs:
        await rig.intake.handle(hostile)
    assert (rig.published, rig.acks.sent, _rejections(logs)) == ([], [], ["malformed"])
    await rig.intake.handle(rig.command())  # the intake still works afterwards
    assert len(rig.published) == 1


async def test_f4_2_oversize_command_refused_even_when_signed(rig: Rig) -> None:
    """A heartbeat answer hands over a validated envelope, so the 8 KB limit is checked here too."""
    command = rig.command()
    command.sig += " " * MAX_COMMAND_BYTES  # base64 decoding skips spaces: the signature still holds
    with capture_logs() as logs:
        await rig.intake.handle(command)
    assert (rig.published, rig.acks.sent, _rejections(logs)) == ([], [], ["malformed"])
    command.sig = command.sig.strip()
    await rig.intake.handle(command)
    assert len(rig.published) == 1


async def test_f4_2_command_wrong_device_ignored(rig: Rig) -> None:
    await rig.intake.handle(rig.command(device_id=str(uuid4())))
    assert (rig.published, rig.acks.sent) == ([], [])


async def test_f4_2_command_expired_ignored(rig: Rig) -> None:
    command = rig.command()
    rig.clock.advance(301)
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.published == []
    assert rig.acks.sent == [(_cmd_id(command), "rejected", "expired")]


async def test_f4_2_command_unknown_kind_ignored(rig: Rig) -> None:
    command = rig.command("shutdown_now")
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.published == []
    assert rig.acks.sent == [(_cmd_id(command), "rejected", "unknown_kind")]


@pytest.mark.parametrize("minutes", [0, 241, 100_000])
async def test_f4_2_add_minutes_out_of_range_ignored(rig: Rig, minutes: int) -> None:
    await rig.intake.handle(rig.command("add_minutes", {"minutes": minutes}))
    assert rig.published == []


async def test_f4_2_command_replay_ignored(rig: Rig) -> None:
    command = rig.command()
    await rig.intake.handle(command)
    await rig.flush_acks()
    with capture_logs() as logs:
        await rig.intake.handle(command)
        await rig.flush_acks()
    assert len(rig.published) == 1
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]  # never "rejected" after "done"
    assert _rejections(logs) == ["replay"]


async def test_f4_2_two_deliveries_at_once_execute_once(rig: Rig) -> None:
    """The WebSocket and a heartbeat answer can carry the same command at the same moment."""
    release = asyncio.Event()

    async def slow(_event: CommandReceived) -> None:
        await release.wait()

    rig.bus.subscribe(CommandReceived, slow)
    command = rig.command()
    first = asyncio.create_task(rig.intake.handle(command))
    second = asyncio.create_task(rig.intake.handle(command))
    await second
    release.set()
    await first
    await rig.flush_acks()
    assert len(rig.published) == 1
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]


async def test_f4_2_replay_ignored_after_restart(rig: Rig) -> None:
    command = rig.command()
    await rig.intake.handle(command)
    await rig.build().handle(command)
    assert len(rig.published) == 1


async def test_f4_2_id_recorded_before_publish(rig: Rig) -> None:
    saved: list[bool] = []

    async def look(event: CommandReceived) -> None:
        text = (rig.folder / "seen_commands.json").read_text(encoding="utf-8")
        saved.append(event.cmd_id in text)

    rig.bus.subscribe(CommandReceived, look)
    await rig.intake.handle(rig.command())
    assert saved == [True]


async def test_f4_2_unsaved_id_never_runs_and_is_not_acknowledged(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object) -> None:
        raise PermissionError("locked")

    command = rig.command()
    with monkeypatch.context() as patch, capture_logs() as logs:
        patch.setattr(seen_commands, "replace_with_retry", refuse)
        await rig.intake.handle(command)
    assert (rig.published, rig.acks.sent) == ([], [])
    assert [entry["code"] for entry in logs if entry["event"] == "command_not_recorded"] == ["seen_store_write_failed"]
    await rig.intake.handle(command)  # the server delivers it again once the disk works
    assert len(rig.published) == 1


async def test_f4_2_failed_ack_is_retried_without_running_again(rig: Rig) -> None:
    command = rig.command("add_minutes", {"minutes": 15})
    rig.acks.failures = 1
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.acks.sent == []
    await rig.intake.handle(command)
    await rig.flush_acks()
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert len(rig.published) == 1
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]
    assert rig.acks.attempts == 2


async def test_f4_2_failed_ack_still_says_done_after_expiry(rig: Rig) -> None:
    command = rig.command()
    rig.acks.failures = 1
    await rig.intake.handle(command)
    await rig.flush_acks()
    rig.clock.advance(600)
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]
    assert len(rig.published) == 1


async def test_f4_2_hanging_ack_times_out_and_is_retried(tmp_path: Path) -> None:
    rig = Rig(tmp_path, ack_timeout_s=0)
    command = rig.command()
    rig.acks.hang = True
    await rig.intake.handle(command)
    await rig.flush_acks()
    rig.acks.hang = False
    await rig.intake.handle(command)  # same process: the unsent answer is kept in memory
    await rig.flush_acks()
    assert len(rig.published) == 1
    assert rig.acks.attempts == 2


async def test_f4_2_unsent_acks_are_bounded(rig: Rig) -> None:
    rig.acks.failures = 100
    commands = [rig.command() for _ in range(70)]
    for command in commands:
        await rig.intake.handle(command)
        await rig.flush_acks()
    rig.acks.failures = 0
    for command in commands:
        await rig.intake.handle(command)
        await rig.flush_acks()
    assert len(rig.acks.sent) == 64
    assert rig.acks.sent[-1] == (_cmd_id(commands[-1]), "done", "")


async def test_f4_2_failed_execution_is_reported_as_rejected(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(_event: object) -> None:
        raise RuntimeError("bus broken")

    monkeypatch.setattr(rig.bus, "publish", boom)
    command = rig.command()
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.acks.sent == [(_cmd_id(command), "rejected", "execution_failed")]


async def test_f4_2_cancelled_delivery_does_not_cut_execution(rig: Rig) -> None:
    """The id is already used, so stopping the channel must not leave the command half done."""
    entered, release, finished = asyncio.Event(), asyncio.Event(), []

    async def slow(event: CommandReceived) -> None:
        entered.set()
        await release.wait()
        finished.append(event.cmd_id)

    rig.bus.subscribe(CommandReceived, slow)
    command = rig.command()
    delivery = asyncio.create_task(rig.intake.handle(command))
    await entered.wait()
    delivery.cancel()
    with pytest.raises(asyncio.CancelledError):
        await delivery
    release.set()
    async with asyncio.timeout(5):
        await rig.acks.delivered.wait()
    await rig.intake.drain(5)
    assert finished == [_cmd_id(command)]
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]


async def test_f4_2_drain_cancels_what_does_not_finish(rig: Rig) -> None:
    entered = asyncio.Event()

    async def stuck(_event: CommandReceived) -> None:
        entered.set()
        await asyncio.Event().wait()

    rig.bus.subscribe(CommandReceived, stuck)
    delivery = asyncio.create_task(rig.intake.handle(rig.command()))
    await entered.wait()
    await rig.intake.drain(0)
    with pytest.raises(asyncio.CancelledError):
        await delivery
    assert rig.acks.sent == []  # we do not know that it finished, so we claim nothing


async def test_f4_2_logs_carry_no_command_body(rig: Rig) -> None:
    command = rig.command("add_minutes", {"minutes": 15})
    rig.acks.failures = 1
    with capture_logs() as logs:
        await rig.intake.handle(command)
        await rig.flush_acks()
        await rig.intake.handle(command)
        await rig.flush_acks()
    text = repr(logs)
    for private in (_cmd_id(command), DEVICE, command.sig, "issued_at"):
        assert private not in text


async def test_f4_2_time_unknown_not_recorded_and_redelivery_works(tmp_path: Path) -> None:
    """Before the first server sync, commands are refused without recording their id."""
    rig = Rig(tmp_path, synced=False)
    command = rig.command()
    with capture_logs() as logs:
        await rig.intake.handle(command)
        await rig.flush_acks()
    assert (rig.published, rig.acks.sent, _rejections(logs)) == ([], [], ["time_unknown"])
    rig.ctx.trusted_time.sync(rig.clock.wall())
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert len(rig.published) == 1
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]


async def test_f4_2_command_expired_during_disk_write_not_published(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """If writing the id to disk pushes past `not_after`, reject as expired before publishing."""
    real_replace = seen_commands.replace_with_retry

    def slow_replace(src: Path, dst: Path) -> None:
        real_replace(src, dst)
        rig.clock.advance(400)

    command = rig.command()
    monkeypatch.setattr(seen_commands, "replace_with_retry", slow_replace)
    with capture_logs() as logs:
        await rig.intake.handle(command)
        await rig.flush_acks()
    assert rig.published == []
    assert _rejections(logs) == ["expired"]
    assert rig.acks.sent == [(_cmd_id(command), "rejected", "expired")]


async def test_f4_2_refusal_rejects_without_publishing_and_marks_id_used(tmp_path: Path) -> None:
    """A command that cannot take effect is rejected, never published, and still uses up its id."""
    closed = True

    def refusal(kind: str) -> str | None:
        return "gate_closed" if closed and kind == "lock" else None

    rig = Rig(tmp_path, refusal=refusal)
    lock_cmd = rig.command("lock")
    await rig.intake.handle(lock_cmd)
    await rig.flush_acks()
    assert rig.published == []
    assert rig.acks.sent == [(_cmd_id(lock_cmd), "rejected", "gate_closed")]
    # Opening the gate later must not let the already-used command run on redelivery.
    closed = False
    await rig.intake.handle(lock_cmd)
    await rig.flush_acks()
    assert rig.published == []
    assert rig.acks.sent == [(_cmd_id(lock_cmd), "rejected", "gate_closed")]
    # An unrefused kind still runs normally.
    refresh_cmd = rig.command("refresh_policy")
    await rig.intake.handle(refresh_cmd)
    await rig.flush_acks()
    assert [event.kind for event in rig.published] == ["refresh_policy"]
    assert rig.acks.sent[-1] == (_cmd_id(refresh_cmd), "done", "")


def _queued_event(value: int) -> UsageEvent:
    return UsageEvent(
        eid=UUID(int=value),
        ts=datetime(2026, 12, 8, tzinfo=UTC),
        device_id=UUID(DEVICE),
        child_id=UUID(int=2),
        type="locked",
        subject="quota",
        duration_sec=0,
        policy_id=UUID(int=3),
    )


@pytest.fixture
def outbox(tmp_path: Path) -> Iterator[Outbox]:
    box = Outbox(tmp_path / "outbox.db")
    for value in range(1, 4):
        box.add(_queued_event(value))
    yield box
    box.close()


async def test_f3_4_purge_clears_outbox(tmp_path: Path, outbox: Outbox) -> None:
    """A real queue and a copy set aside after damage are both gone before "done" is sent."""
    set_aside = tmp_path / ("outbox.db.corrupt-" + "0" * 32)
    set_aside.write_bytes(b"old rows")
    rig = Rig(tmp_path, clear_outbox=outbox.clear)
    command = rig.command("purge")
    for _delivery in range(2):
        await rig.intake.handle(command)
        await rig.flush_acks()
    assert (outbox.count(), set_aside.exists()) == (0, False)
    assert rig.acks.sent == [(_cmd_id(command), "done", "")]


@pytest.mark.parametrize("error", [sqlite3.OperationalError("database is locked"), PermissionError("in use")])
async def test_f3_4_failed_purge_is_never_reported_done(tmp_path: Path, error: Exception) -> None:
    def broken() -> None:
        raise error

    rig = Rig(tmp_path, clear_outbox=broken)
    command = rig.command("purge")
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.acks.sent == [(_cmd_id(command), "rejected", "execution_failed")]


@pytest.mark.parametrize(("fails", "result", "code"), [(False, "done", ""), (True, "rejected", "execution_failed")])
async def test_f3_4_redelivery_after_a_lost_ack_does_not_clear_again(
    tmp_path: Path, fails: bool, result: str, code: str
) -> None:
    calls: list[str] = []

    def clear() -> None:
        calls.append("clear")
        if fails:
            raise PermissionError("in use")

    rig = Rig(tmp_path, clear_outbox=clear)
    rig.acks.failures = 1
    command = rig.command("purge")
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert rig.acks.sent == []
    await rig.intake.handle(command)
    await rig.flush_acks()
    assert calls == ["clear"]
    assert rig.acks.sent == [(_cmd_id(command), result, code)]


async def test_f3_4_a_new_purge_succeeds_after_a_failed_one(tmp_path: Path, outbox: Outbox) -> None:
    errors = [sqlite3.OperationalError("database is locked")]

    def clear() -> None:
        if errors:
            raise errors.pop()
        outbox.clear()

    rig = Rig(tmp_path, clear_outbox=clear)
    first, second = rig.command("purge"), rig.command("purge")
    await rig.intake.handle(first)
    await rig.flush_acks()
    assert outbox.count() == 3
    await rig.intake.handle(second)
    await rig.flush_acks()
    assert outbox.count() == 0
    assert rig.acks.sent == [
        (_cmd_id(first), "rejected", "execution_failed"),
        (_cmd_id(second), "done", ""),
    ]


async def test_f3_4_unsaved_purge_id_clears_nothing(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object) -> None:
        raise PermissionError("locked")

    command = rig.command("purge")
    with monkeypatch.context() as patch:
        patch.setattr(seen_commands, "replace_with_retry", refuse)
        await rig.intake.handle(command)
    assert (rig.clears, rig.acks.sent) == (0, [])
    await rig.intake.handle(command)  # delivered again once the disk works
    assert rig.clears == 1


async def test_f4_2_slow_ack_does_not_delay_next_command(rig: Rig) -> None:
    rig.acks.hang = True
    first, second = rig.command(), rig.command()
    async with asyncio.timeout(1):
        await rig.intake.handle(first)
        await rig.intake.handle(second)
    assert [event.cmd_id for event in rig.published] == [_cmd_id(first), _cmd_id(second)]


async def test_f4_2_pending_acks_capped_at_20_and_extras_retry_on_redelivery(rig: Rig) -> None:
    rig.acks.hang = True
    commands = [rig.command() for _ in range(25)]
    for command in commands:
        await rig.intake.handle(command)
    await asyncio.sleep(0)  # let the spawned background tasks enter Acks.__call__
    assert rig.acks.attempts == 20
    await rig.intake.drain(0)
    rig.acks.hang = False
    # Redeliver one command that exceeded the 20-task cap: ack is sent, command never re-runs.
    await rig.intake.handle(commands[24])
    await rig.flush_acks()
    assert len(rig.published) == 25
    assert rig.acks.sent == [(_cmd_id(commands[24]), "done", "")]


def _policy(rig: Rig, quota_min: int) -> Policy:
    now = rig.clock.wall()
    grid = Schedule.all_open()
    return Policy(
        policy_id="policy",
        child_id="child",
        version=1,
        issued_at=now,
        expires_at=now + timedelta(days=30),
        tz=now.tzinfo,
        quota_min_weekday=quota_min,
        quota_min_weekend=quota_min,
        schedule_weekday=grid,
        schedule_weekend=grid,
        budgets={},
        app_rules=(),
        domain_rules=(),
        category_verdicts={},
        safesearch="strict",
        set_by_display="Parent",
        set_by_at=now,
    )


async def test_f4_2_add_minutes_unlocks(rig: Rig) -> None:
    """End to end with the real meter: signed bytes in, more time and an unlock out."""
    gate = EnforcementGate()
    gate.attach(rig.bus)
    meter = ScreenTimeMeter(
        rig.bus,
        rig.ctx,
        gate=gate,
        store=StateStore(rig.folder / "state.json"),
        standalone=True,
        effective_rules=lambda: NORMAL_RULES,
        session_info=FakeSessionInfo(active=1),
        status_writer=StatusWriter(rig.folder / "status.json"),
        tick_interval_sec=3600,
    )
    unlocked: list[UnlockGranted] = []

    async def record(event: UnlockGranted) -> None:
        unlocked.append(event)

    rig.bus.subscribe(UnlockGranted, record)
    await meter.start()
    try:
        await rig.bus.publish(PolicyActivated(_policy(rig, 1)))
        for _ in range(60):
            rig.clock.advance(1)
            await rig.bus.publish(UserInput(0))
            await meter.tick_once()
        assert meter.snapshot()["remaining_sec"] == 0
        await rig.intake.handle(rig.command("add_minutes", {"minutes": 15}))
        assert meter.snapshot()["remaining_sec"] == 900
        unlock = rig.command("unlock", {"minutes": 5})
        await rig.intake.handle(unlock)
        assert meter.snapshot()["remaining_sec"] == 1200
        assert unlocked == [UnlockGranted(_cmd_id(unlock))]
    finally:
        await meter.stop()


@pytest.mark.parametrize("sender", ["Mẹ", None])
async def test_nt4_the_signed_sender_name_reaches_the_lock_event(rig: Rig, sender: str | None) -> None:
    """T-122: the name is in the signed body, so the lock screen can say who locked the PC."""
    await rig.intake.handle(rig.command(**({} if sender is None else {"actor_display": sender})))
    assert [event.actor_display for event in rig.published] == [sender]
    assert sender is None or sender not in repr(rig.published)  # a name must not slip into a log line
