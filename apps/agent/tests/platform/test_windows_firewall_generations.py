"""T-083: apply() stages a new rule generation, verifies it, enables it and only then sweeps the old rules.

The logic runs against an in-memory rule store that can fail at any operation (before it, in the
middle of it, or after it with a lost reply), so no PowerShell is needed on macOS.

Owner: SV-Client · Task: T-083
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Sequence
from itertools import count
from pathlib import PureWindowsPath
from typing import Any

import pytest
from ogk_agent.platform.fake.writer_lock import FakeWriterLock
from ogk_agent.platform.ports import DohBusyError, DohEndpoint
from ogk_agent.platform.windows.commandrun import CommandResult, checked_group, checked_rule_name
from ogk_agent.platform.windows.firewall import (
    PolicyBackup,
    RegistryValue,
    WindowsDohBlocker,
    _normalise_remote,
    _PowerShellRuleStore,
    _Rule,
    _RuleStore,
)

ENDPOINTS = (
    DohEndpoint("one.test", ("192.0.2.1", "2001:db8::53")),
    DohEndpoint("two.test", ("198.51.100.2",)),
)
PLANNED = {
    *(f"OGK block DoH {host} {proto} 443" for host in ("one.test", "two.test") for proto in ("TCP", "UDP")),
    "OGK block DoT TCP 853",
    "OGK block DoT UDP 853",
}
RULES_IN_PLAN = len(PLANNED)
# Store operations of one apply: the group check, one stage per rule (like one PowerShell process per
# rule), the verify read, the enable call, the read back after enabling, and the sweep.
OP_CHECK = 0
STAGE_OPS = range(1, 1 + RULES_IN_PLAN)
OP_VERIFY, OP_ENABLE, OP_CONFIRM, OP_SWEEP = (RULES_IN_PLAN + 1 + step for step in range(4))
TOTAL_OPS = RULES_IN_PLAN + 5
UNRELATED = {
    "{unrelated-1}": ("Publisher rule", ""),
    "{unrelated-2}": ("OGKtool rule", ""),  # no space after the prefix
    "{unrelated-3}": ("Other OGK block DoH", ""),  # the prefix is not at the start
    "{unrelated-4}": ("OGK block lookalike", "Contoso"),  # has a group that is not ours
}


class InjectedFault(OSError):
    """Stands for a cmdlet that failed, timed out or lost its reply."""


class MemoryRuleStore:
    """Model enabled and disabled rules, groups, legacy ungrouped rules and rules that are not ours."""

    def __init__(self) -> None:
        self.rules: dict[str, dict[str, Any]] = {}
        self.ops: list[str] = []
        self.fail_at: int | None = None
        self.mode = "before"
        self.persistent = False
        self.tamper: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None
        self.enable_does_nothing = False  # an enable call that returns but changes no rule
        self._count = 0
        self._dead = False

    # --- fault injection
    def arm(self, index: int | None, mode: str = "before", *, persistent: bool = False) -> None:
        self.ops.clear()
        self._count, self._dead = 0, False
        self.fail_at, self.mode, self.persistent = index, mode, persistent

    def heal(self) -> None:
        self.fail_at, self._dead = None, False

    def _tick(self, op: str) -> bool:
        index = self._count
        self._count += 1
        self.ops.append(op)
        if self._dead:
            raise InjectedFault(f"dead at operation {index}")
        if index != self.fail_at:
            return False
        if self.mode == "before":
            self._dead = self.persistent
            raise InjectedFault(f"before operation {index}")
        return True

    def _finish(self, fault: bool) -> None:
        if fault:
            self._dead = self.persistent
            raise InjectedFault("lost reply")

    def _bulk(self, op: str, names: list[str], act: Callable[[str], None]) -> None:
        fault = self._tick(op)
        cut = len(names) // 2 if fault and self.mode == "mid" else len(names)
        for name in names[:cut]:
            act(name)
        self._finish(fault)

    # --- seeding and inspection (never fail)
    def add(self, name: str, display: str, group: str = "", *, enabled: bool = True) -> None:
        self.rules[name] = {"group": group, "display": display, "enabled": enabled}

    @staticmethod
    def owned(rule: dict[str, Any]) -> bool:
        group, display = rule["group"].casefold(), rule["display"].casefold()
        return group.startswith("ogk-hard-") or (not group and display.startswith("ogk "))

    def enabled_ids(self) -> set[str]:
        return {name for name, rule in self.rules.items() if self.owned(rule) and rule["enabled"]}

    def owned_rules(self) -> dict[str, dict[str, Any]]:
        return {name: rule for name, rule in self.rules.items() if self.owned(rule)}

    # --- the _RuleStore operations
    def stage(self, group: str, rules: Sequence[_Rule]) -> None:
        for rule in rules:
            fault = self._tick("stage")
            self.rules[rule.rule_id] = {
                "group": group,
                "display": rule.name,
                "enabled": False,
                "protocol": rule.protocol,
                "port": rule.port,
                "remotes": [part.strip("'") for part in rule.remotes.strip("()").split(",")],
                "program": rule.program or "Any",
            }
            self._finish(fault)

    def staged(self, group: str) -> list[dict[str, Any]]:
        fault = self._tick("staged")
        rows = [
            {
                "Name": name,
                "Enabled": str(rule["enabled"]),
                "Action": "Block",
                "Direction": "Outbound",
                "Profile": "Any",
                "Protocol": rule["protocol"],
                "RemotePort": rule["port"],
                "RemoteAddress": rule["remotes"],
                "Program": rule["program"],
            }
            for name, rule in self.rules.items()
            if rule["group"] == group
        ]
        self._finish(fault)
        return self.tamper(rows) if self.tamper and rows else rows

    def enable(self, group: str) -> None:
        names = [name for name, rule in self.rules.items() if rule["group"] == group]
        if self.enable_does_nothing:
            names = []
        self._bulk("enable", names, lambda name: self.rules[name].update(enabled=True))

    def remove_group(self, group: str) -> None:
        names = [name for name, rule in self.rules.items() if rule["group"] == group]
        self._bulk("remove_group", names, self.rules.pop)

    def remove_except(self, group: str) -> None:
        names = [name for name, rule in self.owned_rules().items() if rule["group"] != group]
        self._bulk("remove_except", names, self.rules.pop)

    def remove_all(self) -> None:
        self._bulk("remove_all", list(self.owned_rules()), self.rules.pop)

    def enabled_names(self) -> list[str]:
        fault = self._tick("enabled_names")
        names = [rule["display"] for rule in self.rules.values() if self.owned(rule) and rule["enabled"]]
        self._finish(fault)
        return names


class MemoryBackup:
    def __init__(self) -> None:
        self.data: dict[str, PolicyBackup | None] = {}

    def get(self, key: str) -> PolicyBackup | None:
        return self.data.get(key)

    def put(self, key: str, value: PolicyBackup | None) -> None:
        self.data[key] = value


class MemoryRegistry:
    def __init__(self) -> None:
        self.values: dict[tuple[str, str], RegistryValue] = {}

    def key_exists(self, path: str) -> bool:
        return any(key == path or key.startswith(path + "\\") for key, _ in self.values)

    def read(self, path: str, name: str) -> RegistryValue | None:
        return self.values.get((path, name))

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        self.values[path, name] = value

    def delete_value(self, path: str, name: str) -> None:
        self.values.pop((path, name), None)

    def delete_empty_key(self, path: str) -> None:
        return None


class Harness:
    """One blocker with in-memory parts and a counter that hands out a new generation per call."""

    def __init__(
        self,
        store: MemoryRuleStore | None = None,
        *,
        lock: FakeWriterLock | None = None,
        registry: MemoryRegistry | None = None,
        environ: dict[str, str] | None = None,
        is_file: Callable[[PureWindowsPath], bool] = lambda _path: False,
        generation: Callable[[], str] | None = None,
    ) -> None:
        self.store = store or MemoryRuleStore()
        self.backup, self.registry = MemoryBackup(), registry or MemoryRegistry()
        self.lock = lock or FakeWriterLock()
        self.used: list[str] = []
        numbers = count(1)

        def next_generation() -> str:
            self.used.append(generation() if generation else f"{next(numbers):012x}")
            return self.used[-1]

        self.blocker = WindowsDohBlocker(
            rule_store=self.store,
            generation=next_generation,
            writer_lock=self.lock,
            backup_store=self.backup,
            registry=self.registry,
            environ={} if environ is None else environ,
            is_file=is_file,
        )

    def new_ids(self) -> set[str]:
        return {f"OGK-hard-{self.used[-1]}-{ordinal:02d}" for ordinal in range(RULES_IN_PLAN)}


def seed_unrelated(store: MemoryRuleStore) -> None:
    for name, (display, group) in UNRELATED.items():
        store.add(name, display, group)


def seed_legacy(store: MemoryRuleStore) -> None:
    """Rules of T-052 and the first T-081 versions: no group, a random name, the readable display name."""
    for number, display in enumerate([*sorted(PLANNED), "OGK block DoH old.test TCP 853"]):
        store.add(f"{{legacy-{number}}}", display)


def snapshot_unrelated(store: MemoryRuleStore) -> dict[str, dict[str, Any]]:
    return {name: dict(store.rules[name]) for name in UNRELATED}


def start_state(kind: str) -> Harness:
    harness = Harness()
    seed_unrelated(harness.store)
    if kind == "old-generation":
        harness.blocker.apply(ENDPOINTS)
        assert len(harness.store.enabled_ids()) == RULES_IN_PLAN
    elif kind == "legacy":
        seed_legacy(harness.store)
    return harness


def assert_converged(harness: Harness, unrelated: dict[str, dict[str, Any]]) -> None:
    owned = harness.store.owned_rules()
    assert {rule["display"] for rule in owned.values()} == PLANNED
    assert len(owned) == RULES_IN_PLAN
    assert all(rule["enabled"] for rule in owned.values())  # no disabled leftovers
    assert {rule["group"] for rule in owned.values()} == {f"OGK-hard-{harness.used[-1]}"}  # one generation
    assert snapshot_unrelated(harness.store) == unrelated


# ---- fault injection at every operation -------------------------------------------------


@pytest.mark.parametrize("persistent", [False, True], ids=["one-fault", "process-dies"])
@pytest.mark.parametrize("mode", ["before", "mid", "after"])
@pytest.mark.parametrize("index", range(TOTAL_OPS))
@pytest.mark.parametrize("start", ["clean", "old-generation", "legacy"])
def test_t083_a_failure_never_removes_protection_and_a_retry_converges(
    start: str, index: int, mode: str, persistent: bool
) -> None:
    harness = start_state(start)
    store, unrelated = harness.store, snapshot_unrelated(harness.store)
    before = store.enabled_ids()
    display_before = {name: store.rules[name]["display"] for name in before}

    store.arm(index, mode, persistent=persistent)
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)

    now = store.enabled_ids()
    assert before <= now or harness.new_ids() <= now  # the full old set or the full new set
    covered_now = {store.rules[name]["display"] for name in now} & PLANNED
    assert covered_now >= set(display_before.values()) & PLANNED  # every planned block stays covered
    if index < OP_ENABLE:
        assert now == before  # nothing is enabled and nothing is removed before the enable call
    if index >= OP_ENABLE:
        # Once the enable call is issued the new group is never deleted again: a lost reply may mean it committed.
        assert "remove_group" not in store.ops[OP_ENABLE:]
    if index == OP_CONFIRM:
        assert before <= now and "remove_except" not in store.ops  # no sweep without a confirmed new set
    if index == OP_SWEEP:
        assert harness.new_ids() <= now  # the sweep never touches the new set
    if start == "clean":
        assert len(now) >= len(before)
    assert snapshot_unrelated(store) == unrelated

    store.heal()
    harness.blocker.apply(ENDPOINTS)
    assert_converged(harness, unrelated)
    assert before.isdisjoint(store.rules) or start == "clean"  # the old rules are gone after the retry


@pytest.mark.parametrize("start", ["clean", "old-generation", "legacy"])
def test_t083_a_successful_apply_replaces_old_rules_in_one_pass(start: str) -> None:
    harness = start_state(start)
    unrelated = snapshot_unrelated(harness.store)
    harness.store.arm(None)
    harness.blocker.apply(ENDPOINTS)
    assert_converged(harness, unrelated)
    stages = ["stage"] * RULES_IN_PLAN
    assert harness.store.ops == ["staged", *stages, "staged", "enable", "staged", "remove_except"]
    assert harness.store._count == TOTAL_OPS


def test_t083_failure_during_verification_leaves_nothing_staged() -> None:
    harness = start_state("old-generation")
    old = dict(harness.store.rules)
    harness.store.arm(OP_VERIFY, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.rules == old  # the staged group was removed again
    assert harness.store.ops[-1] == "remove_group"


def test_t083_a_committed_enable_with_a_lost_reply_keeps_the_new_group_and_runs_no_sweep() -> None:
    harness = start_state("old-generation")
    old = harness.store.enabled_ids()
    harness.store.arm(OP_ENABLE, "after")
    with pytest.raises(InjectedFault, match="lost reply"):
        harness.blocker.apply(ENDPOINTS)
    assert harness.new_ids() <= harness.store.enabled_ids() and old <= harness.store.enabled_ids()
    assert "remove_group" not in harness.store.ops and "remove_except" not in harness.store.ops


def test_t083_a_failed_enable_leaves_a_disabled_group_that_the_next_apply_sweeps() -> None:
    harness = start_state("old-generation")
    old = harness.store.enabled_ids()
    harness.store.arm(OP_ENABLE, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.enabled_ids() == old and "remove_group" not in harness.store.ops
    harness.store.heal()
    harness.blocker.apply(ENDPOINTS)
    assert len(harness.store.owned_rules()) == RULES_IN_PLAN


def test_t083_an_enable_that_changed_nothing_stops_before_the_sweep() -> None:
    harness = start_state("old-generation")
    old = harness.store.enabled_ids()
    harness.store.enable_does_nothing = True
    harness.store.arm(None)
    with pytest.raises(RuntimeError, match=r"^doh_enable_unconfirmed$"):
        harness.blocker.apply(ENDPOINTS)
    assert "remove_except" not in harness.store.ops and "remove_group" not in harness.store.ops
    assert harness.store.enabled_ids() == old  # old and new both stay in force; the next apply converges


def test_t083_a_failed_read_back_after_enabling_stops_before_the_sweep() -> None:
    harness = start_state("old-generation")
    harness.store.arm(OP_CONFIRM, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert "remove_except" not in harness.store.ops and "remove_group" not in harness.store.ops
    assert harness.new_ids() <= harness.store.enabled_ids()


def test_t083_failure_after_enable_keeps_the_new_set_without_cleanup() -> None:
    harness = start_state("old-generation")
    harness.store.arm(OP_SWEEP, "mid")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert "remove_group" not in harness.store.ops
    assert harness.new_ids() <= harness.store.enabled_ids()


def test_t083_staged_cleanup_failure_is_ignored_and_the_original_error_is_raised() -> None:
    harness = start_state("old-generation")
    old = harness.store.enabled_ids()
    harness.store.arm(OP_VERIFY, "before", persistent=True)  # the cleanup call fails as well
    with pytest.raises(InjectedFault, match=f"before operation {OP_VERIFY}"):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.enabled_ids() == old


# ---- generation collision ---------------------------------------------------------------------


def test_t083_a_generation_that_is_already_in_use_is_never_staged_over_or_cleaned_up() -> None:
    first = Harness()
    first.blocker.apply(ENDPOINTS)
    active = dict(first.store.rules)
    ids = iter(["000000000001"] * 3)  # the id of the active group is drawn three times
    harness = Harness(first.store, generation=lambda: next(ids))
    harness.store.arm(None)
    with pytest.raises(RuntimeError, match=r"^doh_generation_taken$"):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.ops == ["staged"] * 3  # nothing was staged and no cleanup was armed
    assert harness.store.rules == active


def test_t083_a_repeated_generation_is_resampled() -> None:
    first = Harness()
    first.blocker.apply(ENDPOINTS)
    ids = iter(["000000000001", "000000000001", "0000000000bb"])  # the first id is the active one
    harness = Harness(first.store, generation=lambda: next(ids))
    harness.blocker.apply(ENDPOINTS)
    assert {rule["group"] for rule in harness.store.owned_rules().values()} == {"OGK-hard-0000000000bb"}


def test_t083_a_failing_group_check_arms_no_cleanup() -> None:
    harness = start_state("old-generation")
    old = dict(harness.store.rules)
    harness.store.arm(OP_CHECK, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.ops == ["staged"] and harness.store.rules == old


def test_f2_6_ctrl_c_while_staging_removes_the_staged_rules() -> None:
    """Ctrl+C is not an `Exception`; without its own handling the half-built group stayed on the PC."""
    harness = start_state("old-generation")
    before = harness.store.enabled_ids()
    real_stage = harness.store.stage

    def interrupted(group: str, rules: Sequence[_Rule]) -> None:
        real_stage(group, rules[:3])
        raise KeyboardInterrupt

    harness.store.stage = interrupted  # type: ignore[method-assign]
    with pytest.raises(KeyboardInterrupt):
        harness.blocker.apply(ENDPOINTS)
    assert harness.store.enabled_ids() == before
    assert all(rule["enabled"] for rule in harness.store.owned_rules().values())  # nothing staged is left


def test_t083_policies_are_not_written_when_the_rules_fail() -> None:
    harness = start_state("clean")
    harness.store.arm(OP_ENABLE, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert harness.registry.values == {}
    assert harness.backup.data["browser_policies"] is not None  # the backup comes first


# ---- verification ----------------------------------------------------------------------


def drop_first(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return rows[1:]


def change_first(**changes: Any) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    def tamper(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**rows[0], **changes}, *rows[1:]]

    return tamper


def duplicate_first(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*rows, rows[0]]


def drop_field(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: value for key, value in rows[0].items() if key != "Program"}, *rows[1:]]


@pytest.mark.parametrize(
    "tamper",
    [
        drop_first,  # one rule missing
        duplicate_first,
        drop_field,
        change_first(RemoteAddress=["192.0.2.2", "2001:db8::53"]),  # same count, wrong address
        change_first(RemoteAddress="192.0.2.1"),  # one address missing
        change_first(RemoteAddress=["192.0.2.1", "2001:db8::53", "203.0.113.9"]),  # one address too many
        change_first(RemoteAddress=None),
        change_first(RemoteAddress="Any"),
        change_first(RemoteAddress=["0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255"]),  # a wider range
        change_first(RemotePort="853"),
        change_first(Protocol="UDP"),
        change_first(Action="Allow"),
        change_first(Direction="Inbound"),
        change_first(Enabled="True"),
        change_first(Profile="Domain"),
        change_first(Profile=None),
        change_first(Program="C:\\Windows\\System32\\other.exe"),
        change_first(Name="OGK-hard-000000000009-00"),
    ],
)
def test_t083_a_staged_set_that_differs_from_the_plan_never_reaches_the_enable_call(
    tamper: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> None:
    harness = start_state("old-generation")
    old = harness.store.enabled_ids()
    policies = dict(harness.registry.values)
    harness.store.tamper = tamper
    harness.store.arm(None)

    with pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)

    assert "enable" not in harness.store.ops and "remove_except" not in harness.store.ops
    assert harness.store.enabled_ids() == old
    assert not any(rule["group"] == f"OGK-hard-{harness.used[-1]}" for rule in harness.store.rules.values())
    assert harness.registry.values == policies  # no browser policy is written after a failed verification


@pytest.mark.parametrize(
    "forms",
    [
        ["192.0.2.1/255.255.255.255", "2001:db8::53/128"],
        ["192.0.2.1-192.0.2.1", "2001:db8:0:0:0:0:0:53"],
        ["2001:db8::53", "192.0.2.1/32"],
    ],
)
def test_t083_another_text_form_of_the_same_addresses_is_accepted(forms: list[str]) -> None:
    harness = start_state("clean")
    harness.store.tamper = change_first(RemoteAddress=forms)
    harness.blocker.apply(ENDPOINTS)
    assert len(harness.store.enabled_ids()) == RULES_IN_PLAN


def test_t083_a_split_range_with_the_same_addresses_is_accepted_but_a_gap_is_not() -> None:
    plan_range = "0.0.0.0-126.255.255.255"
    other = "128.0.0.0-255.255.255.255"
    assert _normalise_remote([plan_range, other]) == _normalise_remote(
        [other, "0.0.0.0-100.0.0.0", "100.0.0.1-126.255.255.255"]
    )
    assert _normalise_remote([plan_range, other]) != _normalise_remote([plan_range, "128.0.0.1-255.255.255.255"])
    assert _normalise_remote(["10.0.0.0/8"]) == _normalise_remote(["10.0.0.0/255.0.0.0", "10.0.0.0-10.255.255.255"])
    assert _normalise_remote(["192.0.2.1"]) != _normalise_remote(["192.0.2.2"])
    assert _normalise_remote(["192.0.2.1"]) != _normalise_remote(["::ffff:192.0.2.1"])


@pytest.mark.parametrize(
    "bad", ["Any", "LocalSubnet", "", "10.0.0.5-10.0.0.1", "10.0.0.1-::1", "fe80::1%7", "10.0.0.0/33"]
)
def test_t083_unparsable_or_inverted_remote_addresses_are_errors(bad: str) -> None:
    with pytest.raises(ValueError):
        _normalise_remote([bad])


# ---- identity -------------------------------------------------------------------------


def test_t083_rules_get_a_group_and_an_ordinal_name_per_generation() -> None:
    harness = start_state("clean")
    harness.blocker.apply(ENDPOINTS)
    gen = harness.used[-1]
    assert len(gen) == 12 and int(gen, 16) >= 0
    names = sorted(harness.store.owned_rules())
    assert names == [f"OGK-hard-{gen}-{ordinal:02d}" for ordinal in range(RULES_IN_PLAN)]
    assert {rule["display"] for rule in harness.store.owned_rules().values()} == PLANNED


@pytest.mark.parametrize(
    "generation",
    ["x'; calc; '", "$(calc)", "g\n", "", "AAAAAAAAAAAA", "0000000000a", "00000000000ab", "*", "..", "ünicode0000a"],
)
def test_t083_a_generation_that_is_not_twelve_lower_hex_characters_is_refused_before_any_change(
    generation: str,
) -> None:
    harness = start_state("old-generation")
    harness.store.arm(None)
    blocker = WindowsDohBlocker(
        rule_store=harness.store,
        generation=lambda: generation,
        writer_lock=harness.lock,
        backup_store=harness.backup,
        registry=harness.registry,
        environ={},
    )
    before = dict(harness.store.rules)
    with pytest.raises(ValueError):
        blocker.apply(ENDPOINTS)
    assert harness.store.ops == [] and harness.store.rules == before


def test_t083_the_default_generation_is_twelve_random_hex_characters() -> None:
    seen: set[str] = set()
    for _ in range(5):
        store = MemoryRuleStore()
        blocker = WindowsDohBlocker(
            rule_store=store,
            writer_lock=FakeWriterLock(),
            backup_store=MemoryBackup(),
            registry=MemoryRegistry(),
            environ={},
        )
        blocker.apply(ENDPOINTS)
        (group,) = {rule["group"] for rule in store.owned_rules().values()}
        assert group.startswith("OGK-hard-") and len(group) == len("OGK-hard-") + 12
        seen.add(group)
    assert len(seen) == 5


HOSTILE_NAMES = [
    "x' ; calc ; '",
    "name`n",
    "$(calc)",
    "a;b",
    "line\nbreak",
    "trailing\n",
    'say "hi"',
    "",
    "a" * 129,
    "café",
    "star*",
]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_t083_names_and_groups_that_could_change_the_command_are_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        checked_group(name)
    with pytest.raises(ValueError):
        checked_rule_name(name)


def test_t083_names_and_groups_we_build_are_accepted() -> None:
    assert checked_group("OGK-hard-00000000000a") == "OGK-hard-00000000000a"
    assert checked_rule_name("OGK-hard-00000000000a-07") == "OGK-hard-00000000000a-07"


# ---- status, restore, unrelated rules -----------------------------------------------------


def test_t083_status_counts_enabled_owned_rules_only() -> None:
    harness = start_state("clean")
    store = harness.store
    store.add("a", "OGK block DoH one.test TCP 443", "OGK-hard-000000000001")
    store.add("b", "OGK block DoT TCP 853", "OGK-hard-000000000001")
    store.add("c", "OGK block DNS curl.exe TCP 53", "OGK-hard-000000000002", enabled=False)  # staged leftover
    store.add("d", "OGK block DoH legacy.test UDP 443")  # enabled legacy rule
    store.add("e", "OGK block DoT UDP 853", enabled=False)
    status = harness.blocker.status()
    assert (status.firewall_rules, status.doh_rules, status.dot_rules, status.dns_rules) == (3, 2, 1, 0)


def test_t083_status_does_not_take_the_writer_lock() -> None:
    harness = start_state("clean")
    with harness.lock.acquire():
        assert harness.blocker.status().firewall_rules == 0
    assert harness.lock.acquisitions == 1


def test_t083_restore_removes_every_generation_and_legacy_rule_in_any_state() -> None:
    harness = start_state("legacy")
    harness.store.add("g1", "OGK block DoT TCP 853", "OGK-hard-000000000007", enabled=False)
    harness.store.add("g2", "OGK block DoT UDP 853", "OGK-hard-000000000008")
    harness.blocker.apply(ENDPOINTS)
    unrelated = snapshot_unrelated(harness.store)
    harness.blocker.restore()
    assert harness.store.owned_rules() == {}
    assert snapshot_unrelated(harness.store) == unrelated
    assert len(harness.store.rules) == len(UNRELATED)
    assert harness.backup.data["browser_policies"] is None
    assert harness.blocker.status().firewall_rules == 0


def test_t083_an_ungrouped_ogk_allow_rule_is_now_ours_and_is_swept() -> None:
    """Deliberate widening from "OGK block " to the "OGK " prefix (spec section 2, scoped cleanup)."""
    harness = start_state("clean")
    harness.store.add("support", "OGK allow support")
    harness.blocker.apply(ENDPOINTS)
    assert "support" not in harness.store.rules


def test_t083_unrelated_rules_survive_apply_and_restore() -> None:
    harness = start_state("clean")
    unrelated = snapshot_unrelated(harness.store)
    harness.blocker.apply(ENDPOINTS)
    harness.blocker.apply(ENDPOINTS)
    assert snapshot_unrelated(harness.store) == unrelated
    harness.blocker.restore()
    assert snapshot_unrelated(harness.store) == unrelated


def test_t083_restore_keeps_the_damaged_backup_check_before_removing_rules() -> None:
    harness = start_state("old-generation")
    harness.backup.get = lambda _key: (_ for _ in ()).throw(ValueError("damaged"))  # type: ignore[method-assign]
    before = dict(harness.store.rules)
    with pytest.raises(ValueError):
        harness.blocker.restore()
    assert harness.store.rules == before


# ---- writer lock ------------------------------------------------------------------------


def test_t083_a_second_writer_gets_busy_and_changes_nothing() -> None:
    harness = start_state("old-generation")
    old_rules, old_backup = dict(harness.store.rules), dict(harness.backup.data)
    old_policies = dict(harness.registry.values)
    harness.store.arm(None)
    with harness.lock.acquire():
        with pytest.raises(DohBusyError, match=r"^doh_apply_busy$"):
            harness.blocker.apply(ENDPOINTS)
        with pytest.raises(DohBusyError, match=r"^doh_apply_busy$"):
            harness.blocker.restore()
    assert harness.store.ops == []
    assert harness.store.rules == old_rules and harness.backup.data == old_backup
    assert harness.registry.values == old_policies


def test_t083_apply_and_restore_release_the_lock_even_when_they_fail() -> None:
    harness = start_state("clean")
    harness.store.arm(0, "before")
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS)
    assert harness.lock.held is False
    harness.store.heal()
    harness.blocker.restore()
    assert harness.lock.held is False and harness.lock.acquisitions == 2


def test_t083_apply_without_a_valid_plan_does_not_need_the_lock() -> None:
    harness = start_state("clean")
    with harness.lock.acquire(), pytest.raises(ValueError):
        harness.blocker.apply([DohEndpoint("one.test", ())])


# ---- the PowerShell store -------------------------------------------------------------


class RecordingRunner:
    """Answer each PowerShell call from a queue and keep the argument lists."""

    def __init__(self, *outputs: str) -> None:
        self.outputs: Iterator[str] = iter(outputs)
        self.calls: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
        self.calls.append(tuple(args[7:]))
        return CommandResult(0, next(self.outputs, ""), "")


def powershell_store(runner: RecordingRunner) -> _PowerShellRuleStore:
    from ogk_agent.platform.windows.commandrun import PowerShell

    return _PowerShellRuleStore(PowerShell(runner))


GROUP = "OGK-hard-00000000000a"
MISSING_GROUP_WRAPPER = "} catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }"


def a_rule(program: str | None = None) -> _Rule:
    return _Rule("OGK block DoT TCP 853", "TCP", "853", "('1.2.3.4','5.6.7.8')", program, 3, "00000000000a")


def test_t083_staging_runs_the_new_rule_commands_in_one_process_with_identity_and_disabled() -> None:
    runner = RecordingRunner()
    powershell_store(runner).stage(GROUP, [a_rule(), a_rule(r"C:\Windows\System32\curl.exe")])
    (call,) = runner.calls
    cut = call.index(";")
    first, second = call[:cut], call[cut + 1 :]
    assert first == (
        "New-NetFirewallRule",
        "-Name",
        "'OGK-hard-00000000000a-03'",
        "-Group",
        "'OGK-hard-00000000000a'",
        "-DisplayName",
        "'OGK block DoT TCP 853'",
        "-Direction",
        "Outbound",
        "-Action",
        "Block",
        "-Protocol",
        "TCP",
        "-RemotePort",
        "853",
        "-RemoteAddress",
        "('1.2.3.4','5.6.7.8')",
        "-Profile",
        "Any",
        "-Enabled",
        "False",
        "-PolicyStore",
        "PersistentStore",
    )
    # A per-program rule differs only by the program, placed right after the remote addresses.
    assert second == (*first[:17], "-Program", r"'C:\Windows\System32\curl.exe'", *first[17:])


def test_t083_verify_is_one_call_that_converts_enums_to_text_and_tolerates_a_missing_group() -> None:
    runner = RecordingRunner("")
    assert powershell_store(runner).staged(GROUP) == []  # no output means an empty group
    (call,) = runner.calls
    text = " ".join(call)
    assert call[0] == "& { try {" and MISSING_GROUP_WRAPPER in call
    assert ("-PolicyStore", "PersistentStore", "-Group", f"'{GROUP}'") == call[2:6]
    for converted in (
        "Enabled = $r.Enabled.ToString()",
        "Action = $r.Action.ToString()",
        "Direction = $r.Direction.ToString()",
        "Profile = $r.Profile.ToString()",
    ):
        assert converted in text
    assert "Get-NetFirewallPortFilter" in text and "Get-NetFirewallAddressFilter" in text
    assert "Get-NetFirewallApplicationFilter" in text and "$r = $_" in text
    # Lists are joined in PowerShell: Windows PowerShell 5.1's ConvertTo-Json (depth 2) turns a list
    # at that depth into one space-separated string, seen on a real Windows runner (T-083).
    assert "RemotePort = (@($p.RemotePort) -join ',')" in text
    assert "RemoteAddress = (@($a.RemoteAddress) -join ',')" in text
    assert call[-3:] == ("|", "ConvertTo-Json", "-Compress")


def test_t083_a_joined_address_list_is_read_as_its_items() -> None:
    harness = start_state("clean")
    harness.store.tamper = lambda rows: [
        {**row, "RemoteAddress": ",".join(row["RemoteAddress"]) if isinstance(row["RemoteAddress"], list)
         else row["RemoteAddress"]} for row in rows
    ]  # fmt: skip
    harness.blocker.apply(ENDPOINTS)
    assert len(harness.store.enabled_ids()) == RULES_IN_PLAN


def test_t083_a_space_joined_address_list_is_still_a_mismatch() -> None:
    harness = start_state("clean")
    harness.store.tamper = change_first(RemoteAddress="192.0.2.1 2001:db8::53")
    with pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)


def test_t083_verify_accepts_one_row_as_a_scalar_and_many_as_a_list() -> None:
    row = {"Name": "a", "Enabled": "False", "Action": "Block", "Direction": "Outbound", "Protocol": "TCP",
           "RemotePort": "443", "RemoteAddress": "1.2.3.4", "Program": "Any"}  # fmt: skip
    assert powershell_store(RecordingRunner(json.dumps(row))).staged(GROUP) == [row]
    assert powershell_store(RecordingRunner(json.dumps([row, row]))).staged(GROUP) == [row, row]


def test_t083_enable_is_one_call_for_the_whole_group() -> None:
    runner = RecordingRunner()
    powershell_store(runner).enable(GROUP)
    assert runner.calls == [("Enable-NetFirewallRule", "-PolicyStore", "PersistentStore", "-Group", f"'{GROUP}'")]


def test_t083_removing_a_staged_group_tolerates_a_group_that_does_not_exist() -> None:
    runner = RecordingRunner()
    powershell_store(runner).remove_group(GROUP)
    (call,) = runner.calls
    # Only the lookup is wrapped: an ObjectNotFound raised while deleting must still surface.
    wrapper_end = call.index(MISSING_GROUP_WRAPPER)
    assert call[:6] == ("& { try {", "Get-NetFirewallRule", "-PolicyStore", "PersistentStore", "-Group", f"'{GROUP}'")
    assert call[6:] == (MISSING_GROUP_WRAPPER, "|", "ForEach-Object", "{ Remove-NetFirewallRule -InputObject $_ }")
    assert wrapper_end == 6


def test_t083_the_sweep_and_the_remove_all_filters_are_fixed_text_with_explicit_parentheses() -> None:
    runner = RecordingRunner()
    store = powershell_store(runner)
    store.remove_except(GROUP)
    store.remove_all()
    sweep, everything = (" ".join(call) for call in runner.calls)
    owned_group = "($_.Group -like 'OGK-hard-*')"
    legacy = "([string]::IsNullOrEmpty($_.Group) -and $_.DisplayName -like 'OGK block *')"
    assert f"(({owned_group} -and ($_.Group -ne '{GROUP}')) -or {legacy})" in sweep
    assert f"({owned_group} -or {legacy})" in everything
    assert all("-PolicyStore PersistentStore" in text for text in (sweep, everything))
    assert all("Remove-NetFirewallRule -InputObject $_" in text for text in (sweep, everything))


def test_t083_status_query_selects_the_display_names_of_enabled_owned_rules() -> None:
    runner = RecordingRunner(
        json.dumps([{"DisplayName": "OGK block DoT TCP 853"}, {"DisplayName": "OGK block DoT UDP 853"}])
    )
    assert powershell_store(runner).enabled_names() == ["OGK block DoT TCP 853", "OGK block DoT UDP 853"]
    text = " ".join(runner.calls[0])
    assert "$_.Enabled.ToString() -eq 'True'" in text and "Select-Object" in text
    assert powershell_store(RecordingRunner("")).enabled_names() == []


def test_t083_the_store_port_is_a_protocol_that_the_memory_store_satisfies() -> None:
    store: _RuleStore = MemoryRuleStore()
    assert store is not None


# ---- program paths, per-program rules --------------------------------------------------------

PROGRAM_ENVIRON = {"ProgramFiles": r"D:\Program Files", "SystemRoot": r"E:\Windows"}
CURL = r"E:\Windows\System32\curl.exe"


def installed(path: PureWindowsPath) -> bool:
    return str(path) == CURL or path.name == "chrome.exe"


def program_harness() -> Harness:
    return Harness(environ=PROGRAM_ENVIRON, is_file=installed)


def change_program(new: str) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    """Report another form of the program path for the first rule that covers curl.exe."""

    def tamper(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        target = next(row for row in rows if row["Program"] == CURL)
        return [{**row, "Program": new} if row is target else row for row in rows]

    return tamper


def test_t083_per_program_rules_are_planned_and_verified_against_the_real_expected_path() -> None:
    harness = program_harness()
    harness.blocker.apply(ENDPOINTS)
    programs = {rule["program"] for rule in harness.store.owned_rules().values()}
    assert CURL in programs and "Any" in programs


@pytest.mark.parametrize(
    "reported",
    [
        CURL,
        CURL.upper(),  # Windows paths are case-insensitive
        CURL.lower(),
        "%SystemRoot%\\System32\\curl.exe",
        "%systemroot%\\System32\\CURL.exe",  # variable names are case-insensitive too
        "E:/Windows/System32/curl.exe",
    ],
)
def test_t083_another_form_of_the_same_program_path_is_accepted(reported: str) -> None:
    harness = program_harness()
    harness.store.tamper = change_program(reported)
    harness.blocker.apply(ENDPOINTS)
    assert len(harness.store.enabled_ids()) == len(harness.store.owned_rules())


@pytest.mark.parametrize(
    "reported",
    [
        r"E:\Windows\System32\other.exe",
        r"D:\Windows\System32\curl.exe",
        "%SystemRoot%\\System32\\other.exe",
        "%Unknown%\\System32\\curl.exe",  # an unresolved variable stays as it is and cannot match
        "%ProgramFiles%\\System32\\curl.exe",
        "Any",
        "",
    ],
)
def test_t083_a_different_program_path_is_a_mismatch_that_never_reaches_enable(reported: str) -> None:
    harness = program_harness()
    harness.store.tamper = change_program(reported)
    harness.store.arm(None)
    with pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)
    assert "enable" not in harness.store.ops


def test_t083_a_rule_that_should_have_no_program_must_report_any() -> None:
    harness = program_harness()
    harness.store.tamper = lambda rows: [{**row, "Program": CURL} if row["Program"] == "Any" else row for row in rows]
    with pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)


# ---- a policy write that fails after the rules were replaced ---------------------------------


class FlakyRegistry(MemoryRegistry):
    def __init__(self, fail_on_write: int) -> None:
        super().__init__()
        self.fail_on_write, self.writes = fail_on_write, 0

    def write(self, path: str, name: str, value: RegistryValue) -> None:
        self.writes += 1
        if self.writes == self.fail_on_write:
            raise PermissionError("registry locked")
        super().write(path, name, value)


def test_t083_a_registry_failure_after_the_swap_keeps_the_new_rules_and_a_retry_applies_the_policies() -> None:
    registry = FlakyRegistry(fail_on_write=3)
    harness = Harness(registry=registry)
    seed_unrelated(harness.store)
    seed_legacy(harness.store)
    before = harness.store.enabled_ids()
    unrelated = snapshot_unrelated(harness.store)

    with pytest.raises(PermissionError):
        harness.blocker.apply(ENDPOINTS)

    assert harness.new_ids() <= harness.store.enabled_ids()  # the new set is in force, never less than before
    assert len(harness.store.enabled_ids()) >= len(before) - 1  # only the stale extra legacy rule is gone
    assert len(registry.values) == 2  # two policies were written before the failure

    registry.fail_on_write = 0
    harness.blocker.apply(ENDPOINTS)
    assert_converged(harness, unrelated)
    assert harness.blocker.status().browser_policies  # every policy was applied and reads back
    assert len(registry.values) == 13


@pytest.mark.parametrize(
    ("literal", "v4_endpoints", "v6_endpoints"),
    [
        ("192.0.2.1", ("192.0.2.0", "192.0.2.2"), ()),
        ("2001:db8::53", (), ("2001:db8::52", "2001:db8::54")),
    ],
)
def test_t082_strict_plan_exempts_only_one_tcp_target_and_reblocks_listed_programs(
    literal: str,
    v4_endpoints: tuple[str, ...],
    v6_endpoints: tuple[str, ...],
) -> None:
    from ipaddress import ip_address

    from ogk_agent.platform.windows.firewall import _dns_programs, _remote_items, _rule_plan

    programs = _dns_programs({"ProgramFiles": r"C:\Apps", "SystemRoot": r"C:\Windows"}, lambda _: True)
    groups = {"one.test": [literal]}
    baseline = _rule_plan(groups, programs)
    assert _rule_plan(groups, programs, dot_exempt=None) == baseline
    plan = _rule_plan(groups, programs, dot_exempt=ip_address(literal))
    tcp = next(rule for rule in plan if rule.name == "OGK block DoT TCP 853")
    expected = next(rule for rule in baseline if rule.name == tcp.name)
    extra = [rule for rule in plan if rule.port == "853" and rule.program is not None]
    assert [rule for rule in plan if rule != tcp and rule not in extra] == [
        rule for rule in baseline if rule != expected
    ]
    assert [(rule.name, rule.program) for rule in extra] == [
        (f"OGK block DoT {path.name} TCP 853", str(path)) for path in programs
    ]
    assert all(rule.protocol == "TCP" and _remote_items(rule.remotes) == [literal] for rule in extra)
    version, removed = ip_address(literal).version, int(ip_address(literal))
    before = _normalise_remote(_remote_items(expected.remotes))
    span = next((v, a, b) for v, a, b in before if v == version and a <= removed <= b)
    assert _normalise_remote(_remote_items(tcp.remotes)) == (before - {span}) | {
        (version, span[1], removed - 1),
        (version, removed + 1, span[2]),
    }
    assert all(endpoint in tcp.remotes for endpoint in v4_endpoints + v6_endpoints)


def test_t082_refused_target_preserves_the_full_plan() -> None:
    harness = start_state("old-generation")
    before = list(harness.store.owned_rules().values())
    harness.blocker.apply(ENDPOINTS, dot_server="::ffff:192.0.2.1")
    after = list(harness.store.owned_rules().values())
    assert [{**rule, "group": ""} for rule in after] == [{**rule, "group": ""} for rule in before]


def test_t082_failed_strict_apply_preserves_protection_until_retry() -> None:
    harness = start_state("old-generation")
    before = harness.store.owned_rules().copy()
    harness.store.arm(3)
    with pytest.raises(InjectedFault):
        harness.blocker.apply(ENDPOINTS, dot_server="192.0.2.1")
    assert harness.store.owned_rules() == before

    harness.store.heal()
    harness.blocker.apply(ENDPOINTS, dot_server="192.0.2.1")
    assert harness.store.enabled_ids() == harness.new_ids()
    tcp = next(rule for rule in harness.store.owned_rules().values() if rule["display"] == "OGK block DoT TCP 853")
    assert "128.0.0.0-192.0.2.0" in tcp["remotes"]


PROGRAM_ENV = {"ProgramFiles": r"C:\Apps", "SystemRoot": r"C:\Windows"}


def live_dot_rows(exempt: str | None) -> list[dict[str, Any]]:
    """Describe the enabled 853 rules the way Windows reports them after a matching apply.

    Owner: SV-Client · Task: T-082
    """
    from ipaddress import ip_address

    from ogk_agent.platform.windows.firewall import _dns_programs, _remote_items, _rule_plan

    programs = _dns_programs(PROGRAM_ENV, lambda _: True)
    plan = _rule_plan({}, programs, dot_exempt=None if exempt is None else ip_address(exempt))
    return [
        {
            "DisplayName": rule.name,
            "Protocol": rule.protocol,
            "RemotePort": rule.port,
            "RemoteAddress": _remote_items(rule.remotes),
            "Program": rule.program or "Any",
        }
        for rule in plan
        if rule.port == "853"
    ]


def readback(rows: object, address: str | None) -> tuple[str, RecordingRunner]:
    runner = RecordingRunner(json.dumps(rows) if rows is not None else "")
    blocker = WindowsDohBlocker(runner=runner, environ=PROGRAM_ENV, is_file=lambda _: True)
    return blocker.dot_exemption_status(address), runner  # type: ignore[arg-type]


def drop_one_program_rule(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return rows[:-1]  # the last rule is a per-program rule


def drop_one_of_two_same_named_rules(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # System32 and SysWOW64 give two rules with the same display name; a name-keyed check misses one.
    twin = next(row for row in rows if "nslookup.exe" in row["DisplayName"])
    return [row for row in rows if row is not twin]


def program_rule_to_other_address(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*rows[:-1], {**rows[-1], "RemoteAddress": ["198.51.100.9"]}]


def udp_rule_with_a_hole(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tcp = next(row for row in rows if row["Protocol"] == "TCP" and row["Program"] == "Any")
    return [{**row, "RemoteAddress": tcp["RemoteAddress"]} if row["Protocol"] == "UDP" else row for row in rows]


def tcp_rule_without_a_hole(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    udp = next(row for row in rows if row["Protocol"] == "UDP")
    return [
        {**row, "RemoteAddress": udp["RemoteAddress"]} if row["Protocol"] == "TCP" and row["Program"] == "Any" else row
        for row in rows
    ]


def duplicate_global_rule(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*rows, rows[0]]


def program_rule_for_other_executable(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*rows[:-1], {**rows[-1], "Program": r"C:\Elsewhere\other.exe"}]


MISMATCHES = [
    drop_one_program_rule,
    drop_one_of_two_same_named_rules,
    program_rule_to_other_address,
    udp_rule_with_a_hole,
    tcp_rule_without_a_hole,
    duplicate_global_rule,
    program_rule_for_other_executable,
]


@pytest.mark.parametrize("address", ["192.0.2.1", "2001:db8::53", None])
def test_t082_readback_accepts_exactly_the_planned_853_rules(address: str | None) -> None:
    assert readback(live_dot_rows(address), address)[0] == "ok"


@pytest.mark.parametrize("break_rows", MISMATCHES)
def test_t082_readback_rejects_every_other_set_of_853_rules(
    break_rows: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> None:
    assert readback(break_rows(live_dot_rows("192.0.2.1")), "192.0.2.1")[0] == "mismatch"


def test_t082_readback_of_the_full_block_differs_from_an_exemption_and_the_other_way_round() -> None:
    assert readback(live_dot_rows(None), "192.0.2.1")[0] == "mismatch"  # exempt wanted, not installed
    assert readback(live_dot_rows("192.0.2.1"), None)[0] == "mismatch"  # a stale hole under a full-block plan
    assert readback(live_dot_rows("192.0.2.1"), "192.0.2.2")[0] == "mismatch"  # another resolver


def test_t082_readback_without_enabled_rules_is_missing() -> None:
    assert readback(None, "192.0.2.1")[0] == "missing"
    assert readback(None, None)[0] == "missing"


@pytest.mark.parametrize("refused", ["127.0.0.1", "::1", "::ffff:192.0.2.1", "169.254.0.1", "name.test", "0.0.0.0"])
def test_t082_readback_refuses_an_ineligible_address_without_running_a_command(refused: str) -> None:
    # Loopback would subtract nothing and look like a full block, so the address is checked first.
    status, runner = readback(live_dot_rows(None), refused)
    assert status == "mismatch" and runner.calls == []


def test_t082_readback_only_queries_owned_enabled_rules() -> None:
    status, runner = readback(live_dot_rows("2001:db8::53"), "2001:db8::53")
    assert status == "ok"
    (command,) = runner.calls
    assert ("-PolicyStore", "ActiveStore") == command[command.index("-PolicyStore") :][:2]
    assert ("-Enabled", "True") == command[command.index("-Enabled") :][:2]
    assert "'OGK block DoT *'" in command
    where = command.index("Where-Object")  # only rules in our own groups, never a look-alike
    assert "OGK-hard-" in command[where + 1]
    assert "Get-NetFirewallAddressFilter" in " ".join(command)
    assert "2001:db8::53" not in " ".join(command)
    # Same depth trap as the staged readback (T-083): lists are joined before ConvertTo-Json.
    assert "RemotePort = (@($p.RemotePort) -join ',')" in " ".join(command)
    assert "RemoteAddress = (@($a.RemoteAddress) -join ',')" in " ".join(command)


def spans_without(remotes: list[str], literal: str) -> frozenset[tuple[int, int, int]]:
    """The address spans of a rule after taking one address out, computed with plain integers."""
    from ipaddress import ip_address

    removed, version = int(ip_address(literal)), ip_address(literal).version
    result = set()
    for kind, first, last in _normalise_remote(remotes):
        if kind == version and first <= removed <= last:
            result |= {(kind, first, removed - 1)} if first < removed else set()
            result |= {(kind, removed + 1, last)} if removed < last else set()
        else:
            result.add((kind, first, last))
    return frozenset(result)


@pytest.mark.parametrize(
    "literal",
    [
        "128.0.0.1",  # leaves the single address 128.0.0.0 as a bare entry
        "126.255.255.255",  # the last address of the first range: nothing remains above it
        "192.0.2.1",
        "2001:db8::53",
    ],
)
def test_t082_strict_apply_with_listed_programs_passes_the_staged_check(literal: str) -> None:
    """Run the whole apply with per-program rules, so the staged read-back sees every new rule shape.

    Owner: SV-Client · Task: T-082
    """
    harness = Harness(environ=PROGRAM_ENV, is_file=lambda _: True)
    harness.blocker.apply(ENDPOINTS, dot_server=literal)  # raises doh_stage_mismatch if a rule shape is rejected
    enabled = {rule["display"]: rule for rule in harness.store.owned_rules().values() if rule["enabled"]}
    global_tcp = enabled["OGK block DoT TCP 853"]
    program_rules = [
        rule
        for rule in harness.store.rules.values()
        if rule["port"] == "853" and rule["program"] != "Any" and rule["enabled"]
    ]
    assert len(program_rules) == 10  # 4 browsers + 3 system tools, each in System32 and SysWOW64
    assert all(rule["protocol"] == "TCP" and rule["remotes"] == [literal] for rule in program_rules)
    # Same names for System32 and SysWOW64 copies: both rules exist, not one.
    assert [rule["display"] for rule in program_rules].count("OGK block DoT nslookup.exe TCP 853") == 2
    baseline = {"0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}
    assert _normalise_remote(global_tcp["remotes"]) == spans_without(list(baseline), literal)
    assert _normalise_remote(enabled["OGK block DoT UDP 853"]["remotes"]) == _normalise_remote(list(baseline))
    if literal == "128.0.0.1":
        assert "128.0.0.0" in global_tcp["remotes"]  # the one-address piece is written as a bare address


def test_t082_ipv6_boundary_pieces_pass_the_staged_check() -> None:
    """No valid IPv6 resolver sits next to `::2`, so the plan is built directly for that edge."""
    from ipaddress import ip_address

    from ogk_agent.platform.windows.firewall import _check_staged, _dns_programs, _rule_plan

    harness = Harness(environ=PROGRAM_ENV, is_file=lambda _: True)
    plan = _rule_plan({}, _dns_programs(PROGRAM_ENV, lambda _: True), dot_exempt=ip_address("::3"))
    rules = harness.blocker._numbered(plan)
    harness.store.stage(rules[0].group, rules)
    _check_staged(harness.store.staged(rules[0].group), rules, PROGRAM_ENV)
    tcp = next(rule for rule in rules if rule.name == "OGK block DoT TCP 853")
    assert "'::2'" in tcp.remotes  # a one-address piece below the exempt address


def test_t082_provider_exception_exposes_no_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    from subprocess import TimeoutExpired

    class TimedOut(RecordingRunner):
        """Simulate a timeout whose exception includes private command arguments.

        Owner: SV-Client · Task: T-082
        """

        def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
            raise TimeoutExpired([*args, "2001:db8::53", r"C:\Private", "ab" * 32], timeout)

    blocker = WindowsDohBlocker(runner=TimedOut())
    assert blocker.dot_exemption_status("2001:db8::53") == "mismatch"
    assert capsys.readouterr() == ("", "")


def test_t082_apply_timeout_raises_only_a_fixed_code() -> None:
    from subprocess import TimeoutExpired

    class StageTimeout(RecordingRunner):
        """Time out while the runner holds the proposed firewall command.

        Owner: SV-Client · Task: T-082
        """

        def run(self, args: Sequence[str], *, timeout: float = 20.0) -> CommandResult:
            if "New-NetFirewallRule" in args:
                raise TimeoutExpired(list(args), timeout)
            return CommandResult(0, "", "")

    blocker = WindowsDohBlocker(
        runner=StageTimeout(),
        writer_lock=FakeWriterLock(),
        backup_store=MemoryBackup(),
        registry=MemoryRegistry(),
    )
    with pytest.raises(RuntimeError, match=r"^doh_apply_timeout$") as caught:
        blocker.apply(ENDPOINTS, dot_server="192.0.2.1")
    assert caught.value.__suppress_context__


# ---- a mismatch names the field, never the value (diagnosis on a real PC) ---------------------


def test_t083_a_mismatch_logs_the_field_and_the_address_forms_but_no_value() -> None:
    from structlog.testing import capture_logs

    harness = program_harness()
    harness.store.tamper = lambda rows: [{**row, "RemoteAddress": ["10.0.0.0/255.0.0.0", "Any"]} for row in rows]
    with capture_logs() as logs, pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)
    found = [entry for entry in logs if entry["event"] == "firewall_stage_mismatch"]
    assert found and found[0]["code"] == "remote_address"
    assert found[0]["kind"] == "mask+word"
    assert "10.0.0.0" not in repr(logs)


@pytest.mark.parametrize(
    ("key", "value", "field"),
    [("Profile", "Domain", "state"), ("Protocol", "UDP", "protocol"), ("RemotePort", "53", "remote_port")],
)
def test_t083_each_field_of_a_mismatch_is_named(key: str, value: str, field: str) -> None:
    from structlog.testing import capture_logs

    harness = program_harness()
    harness.store.tamper = lambda rows: [{**row, key: value} for row in rows]
    with capture_logs() as logs, pytest.raises(RuntimeError, match=r"^doh_stage_mismatch$"):
        harness.blocker.apply(ENDPOINTS)
    assert [entry["code"] for entry in logs if entry["event"] == "firewall_stage_mismatch"][:1] == [field]
