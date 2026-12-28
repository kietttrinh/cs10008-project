"""The changes source: who it answers, how it maps the log read, and how it limits reads.

No test here uses a real clock to order events. The slow reads wait on a `threading.Event`
that the test releases, because a worker thread is the one thing the event loop cannot cancel.

Owner: SV-Client · Task: T-098
"""

from __future__ import annotations

import asyncio
import gc
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
from ogk_agent.ipc import tray_messages
from ogk_agent.ipc.tray_changes import ChangesAnswer, ChangesBusy, ConsoleChangesSource
from ogk_agent.ipc.tray_conversation import TrayConversation
from ogk_agent.ipc.tray_presence import TrayPresence
from ogk_agent.modules.screen_time import ScreenTimeMeter
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.pipe import FakePipeServer
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import QuotaWarning
from ogk_agent.service.event_bus import EventBus
from ogk_agent.store.rule_changes import (
    MAX_TRAY_LINES,
    RULE_CHANGES_FILENAME,
    RuleChangesRead,
    RuleChangeStore,
    RuleChangesUnavailable,
)
from ogk_core.domain.policy import safe_default_policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RuleChangeView, RulesSnapshot
from ogk_core.protocol import ipc
from structlog.testing import capture_logs

CHILD = 1
OTHER = 2
_WAIT_SEC = 2.0  # only stops a broken test from hanging; it never orders events

_VIEW: RuleChangeView = {
    "ts": datetime(2026, 4, 15, 19, 30, tzinfo=UTC).isoformat(),
    "actor_display": "Parent",
    "action_code": RuleChangeCode.APP_BLOCKED.value,
    "target": "game.exe",
    "params": {},
}


class ScriptedStore(RuleChangeStore):
    """A store whose tray read returns or raises what the test says, and can block on an event.

    Owner: SV-Client · Task: T-098
    """

    def __init__(self, tmp_path: Path, outcome: RuleChangesRead | BaseException | None = None) -> None:
        super().__init__(tmp_path / "unused.jsonl")
        self.outcome = outcome
        self.limits: list[int] = []
        self.entered = threading.Event()  # set when the worker thread is inside the read
        self.release = threading.Event()  # the read returns once this is set
        self.release.set()  # by default the read does not block
        self.returned = threading.Event()  # set when the read is over, before the worker thread itself returns

    def read_for_tray(self, limit: int = 100) -> RuleChangesRead | None:
        self.limits.append(limit)
        self.entered.set()
        try:
            assert self.release.wait(_WAIT_SEC), "the test never released the worker"
            if isinstance(self.outcome, BaseException):
                raise self.outcome
            return self.outcome
        finally:
            self.returned.set()


@contextmanager
def blocked(store: ScriptedStore) -> Iterator[None]:
    """Block the store's reads; always release them, so a failing test cannot hang the executor."""
    store.release.clear()
    try:
        yield
    finally:
        store.release.set()


def make_source(store: RuleChangeStore, *, policy_active: bool = False) -> ConsoleChangesSource:
    presence = TrayPresence(EventBus(), FakeSessionInfo(active=CHILD))
    return ConsoleChangesSource(store, presence, lambda: policy_active)


async def worker_entered(store: ScriptedStore) -> None:
    assert await asyncio.to_thread(store.entered.wait, _WAIT_SEC), "the worker never started"


async def worker_returned(source: ConsoleChangesSource) -> None:
    """Wait (with a real timeout) until the single-flight read has really finished."""
    async with asyncio.timeout(_WAIT_SEC):
        while source.busy:  # noqa: ASYNC110 - a worker thread's end is not an asyncio event, so poll
            await asyncio.sleep(0.001)


# ------------------------------------------------------------------ who is answered


@pytest.mark.parametrize("session_id", [OTHER, None], ids=["other_session", "unresolved_session"])
async def test_nt5_changes_source_answers_only_for_console_session(tmp_path: Path, session_id: int | None) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    source = make_source(store)
    assert await source.read(session_id) is None
    assert store.limits == []  # a foreign session never even causes a file read
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)


ROWS_IN_ONE_REPLY = 100


async def test_nt5_changes_source_asks_for_more_rows_than_the_reply_holds(tmp_path: Path) -> None:
    """The builder caps at 100 AFTER validation, so the read must leave room to backfill skipped rows."""
    store = ScriptedStore(tmp_path, RuleChangesRead((), 0))
    await make_source(store).read(CHILD)
    assert store.limits == [MAX_TRAY_LINES]
    assert MAX_TRAY_LINES > ROWS_IN_ONE_REPLY


async def test_nt5_changes_hand_edited_log_with_300_invalid_newer_rows_still_shows_the_older_valid_one(
    tmp_path: Path,
) -> None:
    """The cap must come AFTER validation: the file, the source and the builder together, no fakes."""
    path = tmp_path / "log.jsonl"
    snapshot = RulesSnapshot.from_policy(safe_default_policy(child_id="child", now=datetime(2026, 4, 15, tzinfo=UTC)))
    store = RuleChangeStore(path)
    store.commit(301, snapshot, ())  # a valid header and no rows
    stamp = datetime(2026, 4, 15, 19, 30)
    older = RuleChange(
        version=1,
        ts=stamp.replace(tzinfo=UTC).isoformat(),
        actor_display="Older",
        action_code=RuleChangeCode.APP_BLOCKED,
        target="game.exe",
        params={},
    )
    newer = [older.model_copy(update={"version": number, "ts": stamp.isoformat()}) for number in range(2, 302)]
    with path.open("ab") as handle:  # the writer trims to 100 rows; a hand edit does not
        for row in (older, *newer):
            handle.write(row.model_dump_json().encode("utf-8") + b"\n")
    answer = await make_source(store).read(CHILD)
    assert answer is not None
    report, skipped = tray_messages.changes_report(answer.items, total_rejected=answer.rejected)
    assert [item.actor_display for item in report.items] == ["Older"]
    assert skipped == 300


# ------------------------------------------------------------------ how a read is mapped


async def test_nt5_changes_source_carries_the_corrupt_line_count(tmp_path: Path) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 3))
    assert await make_source(store).read(CHILD) == ChangesAnswer((_VIEW,), 3)


async def test_nt5_changes_source_missing_log_without_policy_is_an_empty_answer(tmp_path: Path) -> None:
    source = make_source(ScriptedStore(tmp_path, None), policy_active=False)
    with capture_logs() as logs:
        assert await source.read(CHILD) == ChangesAnswer((), 0)
    assert logs == []


async def test_nt5_changes_source_missing_log_with_policy_is_no_answer(tmp_path: Path) -> None:
    source = make_source(ScriptedStore(tmp_path, None), policy_active=True)
    with capture_logs() as logs:
        assert await source.read(CHILD) is None
    assert logs == [{"event": "pipe_changes_unavailable", "log_level": "warning"}]


@pytest.mark.parametrize(
    "error",
    [RuleChangesUnavailable("C:/secret/path"), PermissionError("C:/secret/path")],
    ids=["unavailable", "oserror"],
)
async def test_nt5_changes_source_unreadable_log_is_no_answer_with_the_error_type_only(
    tmp_path: Path, error: OSError
) -> None:
    source = make_source(ScriptedStore(tmp_path, error))
    with capture_logs() as logs:
        assert await source.read(CHILD) is None
    assert logs == [{"event": "pipe_changes_unavailable", "log_level": "warning", "error_type": type(error).__name__}]
    assert "secret" not in repr(logs)  # never the message of the error


async def test_nt5_changes_source_recovers_after_an_error(tmp_path: Path) -> None:
    store = ScriptedStore(tmp_path, PermissionError("locked"))
    source = make_source(store)
    assert await source.read(CHILD) is None
    store.outcome = RuleChangesRead((_VIEW,), 0)
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)  # the flag was cleared by the failed read


# ------------------------------------------------------------------ one read at a time


async def test_nt1_changes_source_refuses_a_second_read_while_one_runs(tmp_path: Path) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    source = make_source(store)
    with blocked(store):
        first = asyncio.create_task(source.read(CHILD))
        await worker_entered(store)
        with pytest.raises(ChangesBusy):
            await source.read(CHILD)
        assert not first.done()
    assert await first == ChangesAnswer((_VIEW,), 0)
    await worker_returned(source)
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)
    assert len(store.limits) == 2  # the refused call never reached the store


async def test_nt1_changes_source_busy_check_follows_the_console_check(tmp_path: Path) -> None:
    """A foreign session gets "no answer" even while busy: it is not told anything about the service."""
    store = ScriptedStore(tmp_path, RuleChangesRead((), 0))
    source = make_source(store)
    with blocked(store):
        first = asyncio.create_task(source.read(CHILD))
        await worker_entered(store)
        assert await source.read(OTHER) is None
    await first


async def test_nt1_changes_cancelled_reader_does_not_clear_the_flag_before_the_worker_returns(
    tmp_path: Path,
) -> None:
    store = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    source = make_source(store)
    with blocked(store):
        first = asyncio.create_task(source.read(CHILD))
        await worker_entered(store)
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        assert source.busy  # the thread is still inside the read
        with pytest.raises(ChangesBusy):
            await source.read(CHILD)
    await worker_returned(source)
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)


@contextmanager
def one_thread_executor() -> Iterator[tuple[threading.Event, threading.Event]]:
    """Make the loop's default executor a single worker and park that worker in a blocking job.

    While parked, every `asyncio.to_thread` job waits in the queue and is provably NOT started.
    Yields (parked, release): `parked` is set once the worker is occupied, `release` frees it.
    """
    executor = ThreadPoolExecutor(max_workers=1)
    asyncio.get_running_loop().set_default_executor(executor)
    parked, release = threading.Event(), threading.Event()

    def occupy() -> None:
        parked.set()
        release.wait(_WAIT_SEC)

    executor.submit(occupy)
    try:
        yield parked, release
    finally:
        release.set()
        executor.shutdown(wait=False)


async def wait_for_event(event: threading.Event) -> None:
    async with asyncio.timeout(_WAIT_SEC):
        while not event.is_set():  # noqa: ASYNC110 - the default executor is full, so `to_thread` cannot wait
            await asyncio.sleep(0.001)


async def test_nt1_changes_cancelled_before_the_thread_started_still_runs_and_clears(tmp_path: Path) -> None:
    """A thread job that was never started would leave the busy flag set for good (the tab would stay dead)."""
    store = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    source = make_source(store)
    with one_thread_executor() as (parked, release):
        await wait_for_event(parked)
        first = asyncio.create_task(source.read(CHILD))
        await asyncio.sleep(0)  # the read has begun and its job is queued behind the parked one
        assert source.busy and store.limits == []  # provably queued, not started
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        release.set()
        await worker_returned(source)
        assert len(store.limits) == 1  # the job still ran, although its reader was cancelled while it was queued
        assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)


async def test_nt1_changes_failure_after_the_reader_left_is_reported_nowhere(tmp_path: Path) -> None:
    """The reader leaves, then the read fails. No "exception was never retrieved" report may follow."""
    store = ScriptedStore(tmp_path, PermissionError("locked"))
    source = make_source(store)
    reports: list[object] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, context: reports.append(context))
    with blocked(store):
        first = asyncio.create_task(source.read(CHILD))
        await worker_entered(store)
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
    await worker_returned(source)
    await asyncio.sleep(0)
    assert source._inflight is None  # nothing holds the failed job any more, so it can be collected
    gc.collect()
    assert reports == []


async def test_nt1_changes_finished_job_is_released_with_its_rows(tmp_path: Path) -> None:
    source = make_source(ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0)))
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)
    assert source._inflight is None  # the finished job (and the rows it holds) is not kept until the next query


async def test_nt1_changes_error_of_a_finished_job_is_consumed_even_without_a_reader(tmp_path: Path) -> None:
    """`_finished` must read the error itself: no reader is left to do it (the shield only covers one case)."""
    source = make_source(ScriptedStore(tmp_path))
    reports: list[object] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, context: reports.append(context))

    async def fail() -> None:
        raise PermissionError("locked")

    task = asyncio.create_task(fail())
    task.add_done_callback(source._finished)  # type: ignore[arg-type]
    await asyncio.wait({task})  # waits without reading the error: only `_finished` may read it
    await asyncio.sleep(0)  # let the done callbacks run
    del task
    gc.collect()
    assert reports == []


# ------------------------------------------------------------------ the production wiring


@pytest.fixture
def production_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakePipeServer:
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=CHILD))
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)
    return FakePipeServer()


async def ask_production_agent(
    server: FakePipeServer, monkeypatch: pytest.MonkeyPatch, *, policy_version: int = 0
) -> ipc.ServiceToTray | None:
    """Drive the wired agent with a real `QueryView("changes")`. None means no reply came."""
    if policy_version:  # a stand-in meter status: the real meter has no policy in this test
        status = {"phase": "ACTIVE", "remaining_sec": 600, "quota_sec": 3600, "budgets_left": {}}
        monkeypatch.setattr(ScreenTimeMeter, "snapshot", lambda _self: {**status, "policy_version": policy_version})
    finished: asyncio.Queue[None] = asyncio.Queue()
    original = TrayConversation._reply_changes

    async def wrapper(self: TrayConversation, *args: object) -> None:
        try:
            await original(self, *args)  # type: ignore[arg-type]
        finally:
            finished.put_nowait(None)

    monkeypatch.setattr(TrayConversation, "_reply_changes", wrapper)
    agent = agent_module.build_production_agent(
        platform="win32", dns_configurator=FakeDnsConfigurator(), pipe_server=lambda: server
    )
    bridge = next(module for module in agent.modules if isinstance(module, TrayBridge))
    bridge._presence._admit_hello = None  # the tray supervisor is not under test here
    bridge._presence._commit_hello = None
    await bridge.start()
    try:
        client = server.connect(CHILD)
        client.client_send_message(ipc.Hello(session_id=CHILD, tray_version="1"))
        first_frame = await client.next_message()
        if first_frame == ipc.ClearLockScreen(generation=0):
            first_frame = await client.next_message()
        assert isinstance(first_frame, ipc.StatusUpdate)
        assert isinstance(await client.next_message(), ipc.TodayReport)
        client.client_send_message(ipc.QueryView(view="changes"))
        await asyncio.wait_for(finished.get(), _WAIT_SEC)
        await agent.bus.publish(QuotaWarning(1))  # a barrier: it is queued after any reply
        reply = await client.next_message()
        return None if reply == ipc.Warn(minutes_left=1) else reply
    finally:
        await bridge.stop()


async def test_nt5_production_agent_answers_changes_from_its_data_directory(
    tmp_path: Path, production_server: FakePipeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued = datetime(2026, 4, 15, 19, 30, tzinfo=UTC)
    row = RuleChange(
        version=1,
        ts=issued.isoformat(),
        actor_display="Parent",
        action_code=RuleChangeCode.APP_BLOCKED,
        target="game.exe",
        params={},
    )
    snapshot = RulesSnapshot.from_policy(safe_default_policy(child_id="child", now=issued))
    RuleChangeStore(tmp_path / RULE_CHANGES_FILENAME).commit(1, snapshot, (row,))
    reply = await ask_production_agent(production_server, monkeypatch)
    assert isinstance(reply, ipc.PolicyChanges)
    assert [(item.actor_display, item.action_code) for item in reply.items] == [("Parent", "policy.app_blocked")]


async def test_nt5_production_agent_without_log_or_policy_answers_an_empty_list(
    production_server: FakePipeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert await ask_production_agent(production_server, monkeypatch) == ipc.PolicyChanges(items=[])


async def test_nt5_production_agent_with_active_policy_but_no_log_sends_no_reply(
    production_server: FakePipeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first commit failed: "nothing changed" would be false, so the wired probe must see the policy."""
    with capture_logs() as logs:
        assert await ask_production_agent(production_server, monkeypatch, policy_version=7) is None
    assert {"event": "pipe_changes_unavailable", "log_level": "warning"} in logs


# ------------------------------------------------------------------ several children (T-084)


def picking_source(at_pc: list[str | None], stores: dict[str, ScriptedStore]) -> ConsoleChangesSource:
    """A source whose child at the PC is `at_pc[0]`, so a test can change it during a read."""

    def pick(_session: int) -> tuple[str, RuleChangeStore] | None:
        child = at_pc[0]
        return None if child is None else (child, stores[child])

    presence = TrayPresence(EventBus(), FakeSessionInfo(active=CHILD))
    return ConsoleChangesSource(pick, presence, lambda: True)


async def test_t084_each_child_reads_only_their_own_log(tmp_path: Path) -> None:
    an, minh = (ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), rejected)) for rejected in (0, 1))
    at_pc: list[str | None] = ["an"]
    source = picking_source(at_pc, {"an": an, "minh": minh})
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 0)
    at_pc[0] = "minh"
    assert await source.read(CHILD) == ChangesAnswer((_VIEW,), 1)
    at_pc[0] = None  # the parent, or an account that is still being looked up
    assert await source.read(CHILD) is None
    assert (len(an.limits), len(minh.limits)) == (1, 1)


async def test_t084_rows_are_dropped_when_another_child_arrives_during_the_read(tmp_path: Path) -> None:
    an = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    at_pc: list[str | None] = ["an"]
    source = picking_source(at_pc, {"an": an})
    with blocked(an):
        reading = asyncio.create_task(source.read(CHILD))
        await worker_entered(an)
        at_pc[0] = None
    assert await reading is None


class FlippingSessions(FakeSessionInfo):
    """Fast user switches between two questions: each question about the console takes the next answer."""

    def __init__(self, *answers: int) -> None:
        super().__init__(active=answers[-1])
        self._answers = list(answers)

    def active_console_session(self) -> int | None:
        return self._answers.pop(0) if self._answers else super().active_console_session()


async def test_t084_a_session_never_gets_the_log_of_the_child_of_another_session(tmp_path: Path) -> None:
    """Minh's tray (OTHER) asks while the console flips back to An, who is the confirmed child."""
    an = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    asked: list[int] = []

    def pick(session: int) -> tuple[str, RuleChangeStore] | None:
        asked.append(session)
        return ("an", an) if session == CHILD else None

    presence = TrayPresence(EventBus(), FlippingSessions(OTHER, CHILD))
    assert await ConsoleChangesSource(pick, presence, lambda: True).read(OTHER) is None
    assert asked == [OTHER] and an.limits == []


async def test_t084_rows_are_dropped_when_the_session_leaves_the_console_during_the_read(tmp_path: Path) -> None:
    an = ScriptedStore(tmp_path, RuleChangesRead((_VIEW,), 0))
    sessions = FakeSessionInfo(active=CHILD)
    source = ConsoleChangesSource(lambda _session: ("an", an), TrayPresence(EventBus(), sessions), lambda: True)
    with blocked(an):
        reading = asyncio.create_task(source.read(CHILD))
        await worker_entered(an)
        sessions.set_active(OTHER)
    assert await reading is None
