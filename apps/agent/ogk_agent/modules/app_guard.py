"""Identify apps by their files and apply the active policy to running processes."""

from __future__ import annotations

import asyncio
import hashlib
import ntpath
import os
import re
import stat
import sys
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

import structlog
from ogk_core.domain.policy import AppRule, BudgetView, Decision, Policy, ProcessInfo, Verdict

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.platform.ports import ProcessMonitor, ProcessStart
from ogk_agent.service.bus_messages import (
    AppBlocked,
    BudgetExhausted,
    BudgetsChanged,
    ForegroundChanged,
    ForegroundReported,
    PolicyActivated,
    TrayConnected,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate

log = structlog.get_logger()
_HASH_CHUNK_BYTES = 1024**2
_MAX_HASH_BYTES = 512 * 1024**2
_HASH_CACHE_SIZE = 2_000
_SUBJECT_UNSAFE = re.compile(r"[^A-Za-z0-9._\- ]")
_CRITICAL_NAMES = frozenset(
    {"csrss.exe", "winlogon.exe", "lsass.exe", "smss.exe", "services.exe", "wininit.exe", "explorer.exe", "dwm.exe"}
)


class FileHasher:
    """Reuse hashes of unchanged files so repeated launches cost less disk work."""

    def __init__(self) -> None:
        self._cache: OrderedDict[tuple[Path, int, int], str] = OrderedDict()
        self._lock = Lock()

    async def sha256(self, path: Path) -> str | None:
        """Keep disk work off the event loop so the service can still handle tray events."""
        return await asyncio.to_thread(self._hash_file, path)

    def _hash_file(self, path: Path) -> str | None:
        # Hash one file at a time so simultaneous scans cannot read the same file twice.
        with self._lock:
            try:
                metadata = path.stat()
                if not stat.S_ISREG(metadata.st_mode):
                    return None
                if metadata.st_size > _MAX_HASH_BYTES:
                    log.debug("hash_skipped_large")
                    return None
                key = (path, metadata.st_size, metadata.st_mtime_ns)
                if key in self._cache:
                    self._cache.move_to_end(key)
                    return self._cache[key]
                digest = self._read_hash(path, metadata)
            except (OSError, ValueError):
                return None
            if digest is not None:
                self._cache[key] = digest
                if len(self._cache) > _HASH_CACHE_SIZE:
                    self._cache.popitem(last=False)
            return digest

    @staticmethod
    def _read_hash(path: Path, metadata: os.stat_result) -> str | None:
        """Discard a hash if the file changed while it was being read."""
        digest = hashlib.sha256()
        remaining = metadata.st_size
        with path.open("rb") as file:
            while chunk := file.read(_HASH_CHUNK_BYTES):
                remaining -= len(chunk)
                if remaining < 0:
                    return None
                digest.update(chunk)
            current = os.fstat(file.fileno())
            if remaining or (current.st_ino, current.st_mtime_ns) != (metadata.st_ino, metadata.st_mtime_ns):
                return None
        return digest.hexdigest()


class SystemPathGuard:
    """Keep system and agent processes safe even if a policy would block them."""

    def __init__(
        self,
        system_root: str | Path | None = None,
        own_roots: Iterable[str | Path] | None = None,
        critical_names: Iterable[str] = _CRITICAL_NAMES,
    ) -> None:
        system_root = system_root or os.environ.get("SystemRoot")
        if own_roots is None:
            own_roots = (Path(sys.executable).parent, Path(__file__).resolve().parents[1])
        roots = (*own_roots, system_root) if system_root else tuple(own_roots)
        self._roots = tuple(self._normal_path(root) for root in roots)
        self._critical_names = frozenset(name.casefold() for name in critical_names)

    @staticmethod
    def _normal_path(path: str | Path) -> tuple[str, str]:
        """Use complete directory components so a lookalike folder cannot match."""
        native = os.fspath(path)
        if os.name != "nt" and ntpath.splitdrive(native)[0] and not native.startswith("/"):
            # Paths with drive letters can be compared in tests on a non-Windows host.
            return ntpath.normpath(native).casefold(), "\\"
        return os.path.realpath(native).casefold(), os.sep

    def is_protected(self, path: str | Path, name: str) -> bool:
        """Use resolved paths so links and parent segments cannot hide a protected image."""
        if name.casefold() in self._critical_names:
            return True
        try:
            resolved, separator = self._normal_path(path)
        except (OSError, ValueError):
            return True
        return any(
            style == separator and (resolved == root or resolved.startswith(root.rstrip(style) + style))
            for root, style in self._roots
        )


def subject_for(decision: AppRule | Decision | None, exe: str) -> str:
    """Prefer the matched rule's label so the child can recognise a renamed app."""
    name = decision.exe_name if isinstance(decision, AppRule) and decision.exe_name else exe
    return _SUBJECT_UNSAFE.sub("", name)[:253] or "unknown"


def _matching_rule(policy: Policy, proc: ProcessInfo) -> AppRule | None:
    """Recover the label using the same hash-first order as Policy.evaluate_app."""
    first_match = None
    for rule in policy.app_rules:
        if rule.matches(proc):
            if rule.sha256 is not None and proc.sha256 is not None:
                return rule
            if first_match is None:
                first_match = rule
    return first_match


@dataclass(frozen=True, slots=True)
class _ExhaustedBudgets(BudgetView):
    """Keep only the exhausted set because budget messages carry no minute balances."""

    exhausted: frozenset[str] = frozenset()

    def is_exhausted(self, category: str) -> bool:
        return category in self.exhausted

    def minutes_left(self, category: str) -> int | None:
        return 0 if self.is_exhausted(category) else None


class AppGuard(Module):
    """Watch for app starts and end blocked processes only while the tray is present."""

    name = "app_guard"

    def __init__(
        self,
        bus: EventBus,
        ctx: AgentContext,
        *,
        monitor_factory: Callable[[str], ProcessMonitor],
        hasher: FileHasher,
        gate: EnforcementGate,
        path_guard: SystemPathGuard,
        policy_provider: Callable[[], Policy | None] | None = None,
    ) -> None:
        super().__init__(bus, ctx)
        self._factory = monitor_factory
        self._hasher = hasher
        self._gate = gate
        self._path_guard = path_guard
        self._policy_provider = policy_provider
        self._policy: Policy | None = None
        self._budgets = _ExhaustedBudgets()
        self._use_poll = False
        self._monitor: ProcessMonitor | None = None
        self._watcher: asyncio.Task[None] | None = None
        self._scan: asyncio.Task[None] | None = None
        self._scan_needed = False
        self._termination: asyncio.Future[bool] | None = None
        self._reports: set[asyncio.Task[None]] = set()
        self._detail = ""
        self._monitor_failed = False
        self._lifecycle = asyncio.Lock()
        self._evaluation = asyncio.Lock()
        # The Supervisor restarts the same instance, so listeners are registered once.
        bus.subscribe(PolicyActivated, self._on_policy)
        bus.subscribe(BudgetsChanged, self._on_budgets_changed)
        bus.subscribe(BudgetExhausted, self._on_budget_exhausted)
        bus.subscribe(ForegroundReported, self._on_foreground)
        bus.subscribe(TrayConnected, self._on_tray_connected)

    async def start(self) -> None:
        """Let the Supervisor retry with polling if the preferred monitor fails."""
        async with self._lifecycle:
            if self._monitor is not None:
                return
            kind = "poll" if self._use_poll else "wmi"
            self._detail = f"monitor={kind}"
            try:
                monitor = self._factory(kind)
                self._monitor = monitor
                self._detail = f"monitor={monitor.kind}"
                await monitor.start()
            except (Exception, asyncio.CancelledError):
                self._monitor_failed = self._use_poll = True
                raise
            if self._policy is None and self._policy_provider is not None:
                self._policy = self._policy_provider()
            self._monitor_failed = False
            self._watcher = asyncio.create_task(self._consume(monitor))
            self._request_scan()

    async def stop(self) -> None:
        """Cancel observation first, then let any committed termination finish reporting."""
        async with self._lifecycle:
            monitor, self._monitor = self._monitor, None
            tasks = [task for task in (self._watcher, self._scan) if task is not None]
            self._watcher = self._scan = None
            self._scan_needed = False
            for task in tasks:
                task.cancel()
            termination, self._termination = self._termination, None
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
                if termination is not None:
                    await asyncio.gather(asyncio.shield(termination), return_exceptions=True)
            finally:
                if monitor is not None:
                    await monitor.stop()

    async def health(self) -> HealthReport:
        """Treat a dead event stream as a failure even if the monitor still looks healthy."""
        if self._monitor_failed:
            return HealthReport(False, "monitor_failed", self._detail)
        if self._watcher is None or self._monitor is None:
            return HealthReport(False, "not_started", self._detail)
        if self._watcher.done() or not self._monitor.healthy():
            self._monitor_failed = self._use_poll = True
            return HealthReport(False, "monitor_failed", self._detail)
        return HealthReport(True, detail=self._detail)

    async def _consume(self, monitor: ProcessMonitor) -> None:
        """Keep a single listener so starts are processed in order."""
        try:
            async for start in monitor.events():
                await self._enforce(monitor, start)
        except Exception:
            log.warning("app_monitor_failed")

    async def _on_policy(self, event: PolicyActivated) -> None:
        self._policy = event.policy
        self._request_scan()

    async def _on_tray_connected(self, _event: TrayConnected) -> None:
        # While the gate was closed nothing was ended: look at the running programs again now.
        self._request_scan()

    async def _on_budgets_changed(self, event: BudgetsChanged) -> None:
        self._budgets = _ExhaustedBudgets(frozenset(event.exhausted))
        self._request_scan()

    async def _on_budget_exhausted(self, event: BudgetExhausted) -> None:
        self._budgets = _ExhaustedBudgets(self._budgets.exhausted | {event.category})
        self._request_scan()

    def _request_scan(self) -> None:
        """Combine repeated updates and keep one follow-up if a scan is already in progress."""
        if self._watcher is None or self._monitor is None or self._policy is None:
            return
        self._scan_needed = True
        if self._scan is None or self._scan.done():
            self._scan = asyncio.create_task(self._scan_running(self._monitor))

    async def _scan_running(self, monitor: ProcessMonitor) -> None:
        try:
            while self._scan_needed:
                self._scan_needed = False
                for start in await asyncio.to_thread(monitor.running):
                    await self._enforce(monitor, start)
        except Exception:
            log.warning("app_scan_failed")

    @staticmethod
    def _process_info(start: ProcessStart, digest: str | None) -> ProcessInfo | None:
        """Skip invalid names so one bad process report cannot stop enforcement."""
        try:
            return ProcessInfo(start.name, digest)
        except ValueError:
            return None

    def _killable_path(self, monitor: ProcessMonitor, start: ProcessStart) -> Path | None:
        """Resolve an image by identity and check its protection before using it."""
        path = monitor.exe_path(start.pid, start.create_time)
        if path is None or self._path_guard.is_protected(path, start.name):
            return None
        return path

    async def _enforce(self, monitor: ProcessMonitor, start: ProcessStart) -> None:
        """Serialise enforcement so a start and a scan cannot both end the same process."""
        async with self._evaluation:
            if self._policy is None:
                return
            path = await asyncio.to_thread(self._killable_path, monitor, start)
            if path is None:
                return
            proc = self._process_info(start, await self._hasher.sha256(path))
            if proc is None:
                return
            policy, budgets = self._policy, self._budgets
            decision = policy.evaluate_app(proc, budgets)
            if decision.verdict != Verdict.BLOCK:
                return
            if not self._gate.is_open:
                log.debug("app_block_gate_closed", reason_code=decision.reason_code)
                return
            current_path = await asyncio.to_thread(self._killable_path, monitor, start)
            if current_path != path or self._policy is not policy or self._budgets != budgets:
                return
            if not self._gate.is_open:
                log.debug("app_block_gate_closed", reason_code=decision.reason_code)
                return
            subject = subject_for(_matching_rule(policy, proc) or decision, proc.exe_name)
            self._termination = asyncio.get_running_loop().run_in_executor(
                None, monitor.terminate, start.pid, start.create_time
            )
            report = asyncio.create_task(self._report_termination(self._termination, decision, subject))
            self._reports.add(report)
            report.add_done_callback(self._reports.discard)
            await asyncio.shield(report)
            self._termination = None

    async def _report_termination(self, termination: asyncio.Future[bool], decision: Decision, subject: str) -> None:
        """Report a confirmed exit even if shutdown cancelled the watcher that started it."""
        try:
            terminated = await termination
        except Exception:
            log.warning("app_terminate_failed")
            return
        # Shutdown can wait for the OS result, but a subscriber may itself call stop().
        if terminated:
            await self.bus.publish(AppBlocked(subject, decision.category, decision.reason_code, decision.set_by))

    async def _on_foreground(self, event: ForegroundReported) -> None:
        """Resolve duplicate names by start time so the current app gets the right budget."""
        monitor, watcher = self._monitor, self._watcher
        if monitor is None or watcher is None:
            return
        category = await self._foreground_category(monitor, event.exe_name)
        if self._watcher is watcher:
            await self.bus.publish(ForegroundChanged(event.exe_name, category))

    async def _foreground_category(self, monitor: ProcessMonitor, name: str) -> str:
        """Read the image before matching so a renamed app still counts toward its category."""
        if self._policy is None:
            return "uncategorized"
        snapshot = await asyncio.to_thread(monitor.running)
        start = max(
            (candidate for candidate in snapshot if candidate.name.casefold() == name.casefold()),
            key=lambda candidate: candidate.create_time,
            default=None,
        )
        if start is None:
            return "uncategorized"
        path = await asyncio.to_thread(monitor.exe_path, start.pid, start.create_time)
        if path is None:
            return "uncategorized"
        proc = self._process_info(start, await self._hasher.sha256(path))
        return self._policy.evaluate_app(proc, self._budgets).category if proc else "uncategorized"
