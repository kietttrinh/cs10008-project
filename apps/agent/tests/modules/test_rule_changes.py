"""Exercise local rule history across real store writes and cached policy activations.

Owner: SV-Client · Task: T-075
"""

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from threading import get_ident
from typing import BinaryIO
from unittest.mock import patch as mock_patch

import pytest
from ogk_agent.modules.rule_changes import RuleChangeRecorder
from ogk_agent.service.bus_messages import AppBlocked, CommandReceived, DomainBlocked, PolicyActivated
from ogk_agent.store import rule_changes
from ogk_agent.store.rule_changes import MAX_FILE_BYTES, MAX_ITEMS_BYTES, RuleChangeStore
from ogk_core.domain.policy import AppRule, DomainRule, Verdict, safe_default_policy
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RulesSnapshot
from structlog.testing import capture_logs

from apps.agent.tests.modules.test_policy_engine import EngineSetup


@pytest.fixture
def setup(tmp_path: Path) -> tuple[EngineSetup, RuleChangeStore, Path]:
    engine = EngineSetup(tmp_path / "policy.json")
    path = tmp_path / "rule_changes.jsonl"
    store = RuleChangeStore(path)
    RuleChangeRecorder(engine.bus, engine.ctx, store=store)
    return engine, store, path


async def test_nt4_signed_quota_records_actor_and_issue_time(setup: tuple[EngineSetup, RuleChangeStore, Path]) -> None:
    engine, store, path = setup
    initial = engine.envelope(1)
    newer = engine.envelope(
        2, quota_min={"weekday": 60, "weekend": 150}, set_by={"display": "Mẹ", "at": engine.clock.wall().isoformat()}
    )
    async with engine.running():
        assert engine.version() == 0
        assert not path.exists()
        await engine.receive(initial)
        (first,) = store.read(100)
        assert first["action_code"] == "policy.first_applied"
        assert first["params"] == {}
        await engine.receive(newer)
    change, first = store.read(100)
    assert change == {
        "ts": newer.body["issued_at"],
        "actor_display": "Mẹ",
        "action_code": "policy.quota_updated",
        "target": "",
        "params": {"day_type": "weekday", "from_min": 90, "to_min": 60},
    }


async def test_f4_4_safe_default_activation_leaves_no_history_or_warning(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, _, path = setup
    with capture_logs() as logs:
        async with engine.running():
            assert [event.policy.version for event in engine.activated] == [0]
    assert not path.exists()
    assert not [entry for entry in logs if entry["log_level"] == "warning"]


async def test_f4_4_missing_history_starts_without_a_discard_warning(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, store, _ = setup
    engine.cache.save(engine.envelope(1))
    with capture_logs() as logs:
        async with engine.running():
            assert engine.version() == 1
    assert not [entry for entry in logs if entry["log_level"] == "warning"]
    (first,) = store.read()
    assert first["action_code"] == "policy.first_applied"


async def test_f4_4_replayed_older_and_unchanged_versions(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, store, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(1))
        await engine.receive(engine.envelope(2))
    initial = path.read_bytes()
    assert json.loads(initial.splitlines()[0])["processed_version"] == 2
    assert len(store.read(100)) == 1
    for version in (2, 1):
        replay = engine.envelope(version, quota_min={"weekday": 60, "weekend": 150})
        await engine.bus.publish(PolicyActivated(parse_policy_body(replay.body)))
    restarted = EngineSetup(engine.path)
    RuleChangeRecorder(restarted.bus, restarted.ctx, store=RuleChangeStore(path))
    async with restarted.running():
        assert restarted.version() == 2
    assert path.read_bytes() == initial


async def test_nt5_startup_reconciles_version_jump_and_marks_every_item(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, store, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(3))
    engine.cache.save(engine.envelope(7, quota_min={"weekday": 60, "weekend": 70}))
    restart = EngineSetup(engine.path)
    RuleChangeRecorder(restart.bus, restart.ctx, store=RuleChangeStore(path))
    async with restart.running():
        assert restart.version() == 7
    weekend, weekday, first = store.read(100)
    for item in (weekend, weekday):
        assert item["action_code"] == "policy.quota_updated"
        assert item["params"] | {"merged": True, "from_version": 3, "to_version": 7} == item["params"]
        assert item["params"]["merged"] is True
    assert first["action_code"] == "policy.first_applied"


def fail_disk(*args: object, **kwargs: object) -> None:
    raise OSError("disk failed")


@pytest.mark.parametrize("step", ["temp_write", "flush", "fsync", "replace", "partial_temp_after_crash"])
async def test_f4_4_atomic_commit_failures_reconcile_on_restart(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    monkeypatch: pytest.MonkeyPatch,
    step: str,
) -> None:
    engine, store, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(1))
        original = path.read_bytes()
        env = engine.envelope(2, quota_min={"weekday": 60, "weekend": 70})
        engine.cache.save(env)
        engine.bus.subscribe(PolicyActivated, engine.record_activation)
        with monkeypatch.context() as patch, capture_logs() as logs:
            fail_commit_at(patch, step)
            await engine.bus.publish(PolicyActivated(parse_policy_body(env.body)))
        assert [event.policy.version for event in engine.activated[-2:]] == [2, 2]
        assert logs == [{"event": "rule_changes_store_failed", "log_level": "warning"}]
        assert path.read_bytes() == original
        assert bool(list(path.parent.glob("*.tmp"))) == (step == "partial_temp_after_crash")
    restart = EngineSetup(engine.path)
    RuleChangeRecorder(restart.bus, restart.ctx, store=RuleChangeStore(path))
    async with restart.running():
        assert restart.version() == 2
    assert [item["action_code"] for item in store.read(100)] == ["policy.quota_updated"] * 2 + ["policy.first_applied"]
    assert json.loads(path.read_bytes().splitlines()[0])["processed_version"] == 2


def fail_commit_at(patch: pytest.MonkeyPatch, step: str) -> None:
    write_temp = RuleChangeStore._write_temp

    def fail_buffer_operation(handle: BinaryIO, raw: bytes) -> None:
        operation = "write" if step == "temp_write" else "flush"
        with mock_patch.object(handle, operation, side_effect=OSError("temporary file failed")):
            write_temp(handle, raw)

    if step in {"temp_write", "flush"}:
        patch.setattr(RuleChangeStore, "_write_temp", staticmethod(fail_buffer_operation))
    elif step == "fsync":
        patch.setattr(rule_changes.os, "fsync", fail_disk)
    elif step == "replace":
        patch.setattr(rule_changes, "replace_with_retry", fail_disk)
    else:
        patch.setattr(RuleChangeStore, "_write_temp", leave_partial_temp)
        patch.setattr(Path, "unlink", fail_disk)


def leave_partial_temp(self: RuleChangeStore, handle: BinaryIO, raw: bytes) -> None:
    handle.write(raw[:23])
    raise OSError("write interrupted")


@pytest.mark.parametrize(
    "raw",
    [b"", b"not json", b'{"v":true}', b'{"v":1,"processed_version":1,"snapshot":{}}', None],
    ids=["empty", "invalid-json", "invalid-version", "invalid-snapshot", "oversized"],
)
async def test_f4_4_unusable_history_warns_and_rebuilds_from_active_policy(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    raw: bytes | None,
) -> None:
    engine, store, path = setup
    if raw is None:
        snapshot = RulesSnapshot.from_policy(parse_policy_body(engine.envelope(1).body))
        store.commit(1, snapshot, ())
        with path.open("ab") as handle:
            handle.truncate(MAX_FILE_BYTES + 1)
    else:
        path.write_bytes(raw)
    engine.cache.save(engine.envelope(5))
    with capture_logs() as logs:
        async with engine.running():
            assert engine.version() == 5
    assert [entry for entry in logs if entry["log_level"] == "warning"] == [
        {"event": "rule_changes_state_discarded", "log_level": "warning"}
    ]
    (first,) = store.read(100)
    assert first["action_code"] == "policy.first_applied"


async def test_f4_4_corrupt_item_lines_are_skipped_and_counted(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, store, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(1))
    header, first = path.read_bytes().splitlines()
    bad_params = json.loads(first) | {"params": {"object": {}}}
    future = json.loads(first) | {"version": 2}
    path.write_bytes(
        b"\n".join([header, b"\xff", first, json.dumps(bad_params).encode(), json.dumps(future).encode(), b""])
    )
    state = store.load()
    assert state is not None and state.corrupt_lines == 3
    assert len(store.read(100)) == 1
    with path.open("ab") as handle:
        handle.truncate(MAX_FILE_BYTES + 1)
    assert store.load() is None
    assert store.read(100) == ()


@pytest.mark.parametrize(("wide", "expected_count"), [(False, 100), (True, None)])
def test_f4_4_log_is_bounded_by_item_count_and_bytes(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    wide: bool,
    expected_count: int | None,
) -> None:
    engine, store, path = setup
    snapshot = RulesSnapshot.from_policy(parse_policy_body(engine.envelope(1).body))
    changes = tuple(
        RuleChange(
            version=i,
            ts="2026-11-30T00:00:00+00:00",
            actor_display="🙂" * 64 if wide else "Parent",
            action_code=RuleChangeCode.APP_BLOCKED,
            target="🙂" * 253 if wide else "game.exe",
            params={},
        )
        for i in range(1, 151)
    )
    store.commit(150, snapshot, changes)
    header_size = len(path.read_bytes().split(b"\n", 1)[0]) + 1
    assert path.stat().st_size - header_size <= MAX_ITEMS_BYTES
    state = store.load()
    assert state is not None
    if expected_count is None:
        assert 0 < len(state.items) < 100
    else:
        assert len(state.items) == expected_count
    assert [item.version for item in state.items] == list(range(151 - len(state.items), 151))
    assert len(store.read(10)) == 10
    assert store.read(1)[0] == store.read(500)[0]
    assert store.read(0) == ()


async def test_nt5_hostile_signed_names_remain_one_json_line(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, store, path = setup
    name = "x\n\r\x1b\u2028" + "z" * 250
    parent = "Mẹ\n\x00\r"
    async with engine.running():
        await engine.receive(engine.envelope(1))
        await engine.receive(
            engine.envelope(
                2,
                apps=[{"name": name, "category": "games", "verdict": "block"}],
                set_by={"display": parent, "at": engine.clock.wall().isoformat()},
            )
        )
    assert len(path.read_bytes().splitlines()) == 3
    item, _ = store.read(100)
    assert item["target"] == name[:253]
    assert item["actor_display"] == parent
    assert type(item["action_code"]) is str
    assert set(item) == {"target", "params", "action_code", "ts", "actor_display"}


async def test_f3_4_and_f4_4_subscription_excludes_signed_commands_and_purge(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
) -> None:
    engine, _, path = setup
    subscriptions = {
        event
        for event, handlers in engine.bus._subs.items()
        if any(isinstance(getattr(handler, "__self__", None), RuleChangeRecorder) for handler in handlers)
    }
    assert subscriptions == {PolicyActivated}
    async with engine.running():
        await engine.receive(engine.envelope(1))
        original = path.read_bytes()
        await engine.bus.publish(CommandReceived("lock-1", "lock", {}))
        await engine.bus.publish(CommandReceived("time-1", "add_minutes", {"minutes": 5}))
        await engine.bus.publish(CommandReceived("unlock-1", "unlock", {}))
        assert path.read_bytes() == original


async def test_f4_4_enforcement_events_do_not_log_usage(setup: tuple[EngineSetup, RuleChangeStore, Path]) -> None:
    engine, _, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(1))
        original = path.read_bytes()
        await engine.bus.publish(AppBlocked("used.exe", "games", "app_blocked", "Parent"))
        await engine.bus.publish(DomainBlocked("used.example", "games", "domain_blocked", "Parent"))
        assert path.read_bytes() == original


async def test_f4_4_concurrent_activations_write_off_loop_in_order(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, store, _ = setup
    loop_thread = get_ident()
    threads: list[int] = []
    original = store.commit

    def record_thread(
        version: int,
        snapshot: RulesSnapshot | None,
        items: tuple[RuleChange, ...],
        *,
        last_cmd_ids: tuple[str, ...] = (),
    ) -> None:
        threads.append(get_ident())
        original(version, snapshot, items, last_cmd_ids=last_cmd_ids)

    monkeypatch.setattr(store, "commit", record_thread)
    activations = [PolicyActivated(parse_policy_body(engine.envelope(i).body)) for i in (1, 2, 1)]
    await asyncio.gather(*(engine.bus.publish(event) for event in activations))
    state = store.load()
    assert state is not None and state.processed_version == 2
    assert len(state.items) == 1
    assert len(threads) == 2 and loop_thread not in threads


@pytest.mark.parametrize("wrong_v", [True, 1.0, "1"])
def test_f4_4_header_requires_integer_schema_version(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    wrong_v: object,
) -> None:
    engine, store, path = setup
    snapshot = RulesSnapshot.from_policy(parse_policy_body(engine.envelope(1).body))
    raw = {"v": wrong_v, "processed_version": 1, "snapshot": json.loads(snapshot.to_json())}
    path.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    assert store.load() is None


async def test_f4_4_read_failure_preserves_history(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, store, path = setup
    async with engine.running():
        await engine.receive(engine.envelope(1))
        await engine.receive(engine.envelope(2, quota_min={"weekday": 60, "weekend": 150}))
    original = path.read_bytes()
    open_path = Path.open

    def fail_read(file: Path, mode: str, **kwargs: object) -> BinaryIO:
        if file == path and mode == "rb":
            raise PermissionError("temporary read failure")
        return open_path(file, mode)

    update = parse_policy_body(engine.envelope(3).body)
    with monkeypatch.context() as patch, capture_logs() as logs:
        patch.setattr(Path, "open", fail_read)
        await engine.bus.publish(PolicyActivated(update))
    assert logs == [{"event": "rule_changes_store_failed", "log_level": "warning"}]
    assert path.read_bytes() == original
    assert len(store.read(100)) == 2


async def test_f4_4_restart_after_replace_keeps_complete_commit(
    setup: tuple[EngineSetup, RuleChangeStore, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, store, path = setup
    replace_file = rule_changes.replace_with_retry

    def interrupt_after_replace(source: Path, destination: Path) -> None:
        replace_file(source, destination)
        raise OSError("interrupted after replace")

    async with engine.running():
        await engine.receive(engine.envelope(1))
        with monkeypatch.context() as patch:
            patch.setattr(rule_changes, "replace_with_retry", interrupt_after_replace)
            await engine.receive(engine.envelope(2, quota_min={"weekday": 60, "weekend": 70}))
    complete = path.read_bytes()
    assert json.loads(complete.splitlines()[0])["processed_version"] == 2
    assert len(store.read(100)) == 3

    restart = EngineSetup(engine.path)
    RuleChangeRecorder(restart.bus, restart.ctx, store=RuleChangeStore(path))
    async with restart.running():
        assert restart.version() == 2
    assert path.read_bytes() == complete


async def test_f4_4_snapshot_over_the_header_limit_preserves_baseline(
    setup: tuple[EngineSetup, RuleChangeStore, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, store, path = setup
    monkeypatch.setattr(rule_changes, "MAX_HEADER_BYTES", 8 * 1024)
    prefix = ".".join(["a" * 63] * 3)
    domains = [{"suffix": f"{prefix}.{i}.example", "category": "games", "verdict": "block"} for i in range(300)]
    async with engine.running():
        await engine.receive(engine.envelope(1))
        initial = path.read_bytes()
        await engine.receive(engine.envelope(2, domains=domains))
        assert engine.version() == 2
        assert path.read_bytes() == initial
        await engine.receive(engine.envelope(3, quota_min={"weekday": 60, "weekend": 150}))
    assert store.read(1)[0]["params"] == {
        "day_type": "weekday",
        "from_min": 90,
        "to_min": 60,
        "merged": True,
        "from_version": 1,
        "to_version": 3,
    }


def _blocked_snapshot(domain_count: int, app_count: int) -> RulesSnapshot:
    base = safe_default_policy(child_id="child", now=datetime(2026, 11, 30, tzinfo=UTC))
    domains = tuple(
        DomainRule(f"domain:site{i:05d}.example", "games", Verdict.BLOCK, "Parent", f"site{i:05d}.example")
        for i in range(domain_count)
    )
    apps = tuple(
        AppRule(f"app:{i:064x}", "games", Verdict.BLOCK, "Parent", f"{i:064x}", f"game{i:04d}.exe")
        for i in range(app_count)
    )
    return RulesSnapshot.from_policy(replace(base, version=1, domain_rules=domains, app_rules=apps))


def test_t075_policy_with_many_domain_rules_still_gets_a_log(tmp_path: Path) -> None:
    """The policy parser accepts up to 20,000 domain rules; the log must not stop at about 1,400."""
    snapshot = _blocked_snapshot(1500, 0)
    store = RuleChangeStore(tmp_path / "rule_changes.jsonl")
    store.commit(1, snapshot, ())
    state = store.load()
    assert state is not None and state.snapshot == snapshot


def test_t075_policy_at_the_parser_limits_commits_and_reads_back(tmp_path: Path) -> None:
    """20,000 domain rules and 2,000 app rules with hashes are valid, so the baseline must be kept."""
    snapshot = _blocked_snapshot(20000, 2000)
    path = tmp_path / "rule_changes.jsonl"
    store = RuleChangeStore(path)
    item = RuleChange(
        version=1,
        ts="2026-11-30T00:00:00+00:00",
        actor_display="Parent",
        action_code=RuleChangeCode.FIRST_APPLIED,
        target="",
        params={},
    )
    store.commit(1, snapshot, (item,))
    assert path.stat().st_size <= MAX_FILE_BYTES
    state = store.load()
    assert state is not None
    assert state.snapshot == snapshot and state.items == (item,)
    assert len(store.read(100)) == 1


def test_t075_header_limit_holds_for_the_longest_valid_entries(tmp_path: Path) -> None:
    """Longest host names, longest app names (every character escaped) and hashes at the parser limits."""
    base = safe_default_policy(child_id="child", now=datetime(2026, 11, 30, tzinfo=UTC))
    prefix = ".".join(["a" * 63] * 3)
    domains = tuple(
        DomainRule("domain:x", "games", Verdict.BLOCK, "Parent", f"{prefix}.{i:05d}{'d' * 55}") for i in range(20000)
    )
    apps = tuple(
        AppRule("app:x", "games", Verdict.BLOCK, "Parent", f"{i:064x}", f"{i:04d}" + "\x01" * 251) for i in range(2000)
    )
    snapshot = RulesSnapshot.from_policy(replace(base, version=1, domain_rules=domains, app_rules=apps))
    store = RuleChangeStore(tmp_path / "rule_changes.jsonl")
    store.commit(1, snapshot, ())
    state = store.load()
    assert state is not None and state.snapshot == snapshot


def test_t075_items_stay_bounded_beside_a_large_snapshot(tmp_path: Path) -> None:
    snapshot = _blocked_snapshot(5000, 500)
    path = tmp_path / "rule_changes.jsonl"
    store = RuleChangeStore(path)
    changes = tuple(
        RuleChange(
            version=i,
            ts="2026-11-30T00:00:00+00:00",
            actor_display="🙂" * 64,
            action_code=RuleChangeCode.APP_BLOCKED,
            target="🙂" * 253,
            params={},
        )
        for i in range(1, 151)
    )
    store.commit(150, snapshot, changes)
    _, *item_lines = path.read_bytes().removesuffix(b"\n").split(b"\n")
    assert sum(len(line) + 1 for line in item_lines) <= MAX_ITEMS_BYTES
    assert 0 < len(item_lines) < 100
    state = store.load()
    assert state is not None and state.snapshot == snapshot


def test_t075_a_file_beyond_the_policy_limits_is_refused_on_read(tmp_path: Path) -> None:
    path = tmp_path / "rule_changes.jsonl"
    store = RuleChangeStore(path)
    store.commit(1, _blocked_snapshot(10, 1), ())
    with path.open("ab") as handle:
        handle.truncate(MAX_FILE_BYTES + 1)
    assert store.load() is None
