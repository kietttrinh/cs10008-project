"""Identify apps by their files and apply the active policy to running processes.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import ntpath
import os
import re
import stat
import sys
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from threading import Lock, Thread

import structlog
from ogk_core.domain.policy import AppRule, BudgetView, Decision, Policy, ProcessInfo, Verdict

from ogk_agent.modules.base import AgentContext, HealthReport, Module
from ogk_agent.modules.profile_scope import ProfileScope
from ogk_agent.platform.ports import FileOwnerReader, ProcessMonitor, ProcessStart
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import (
    ActiveProfileChanged,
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
_HASH_TIMEOUT_SEC = 10.0
_RESCAN_INTERVAL_SEC = 60.0
_CacheKey = tuple[Path, int, int, int, int]
_FALLBACK_SYSTEM_ROOT = "C:\\Windows"
# Owners of files that Windows itself installed: SYSTEM, Administrators and TrustedInstaller.
TRUSTED_FILE_OWNERS = frozenset(
    {
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    }
)
_SERVICE_ACCOUNTS = frozenset({"system", "local service", "network service"})
_SUBJECT_UNSAFE = re.compile(r"[^A-Za-z0-9._\- ]")
_CRITICAL_NAMES = frozenset(
    {"csrss.exe", "winlogon.exe", "lsass.exe", "smss.exe", "services.exe", "wininit.exe", "explorer.exe", "dwm.exe"}
)


class FileHasher:
    """Reuse hashes of unchanged files so repeated launches cost less disk work.

    Reading a file can hang (a dead network share, a removable drive the child pulled out).
    Python cannot cancel a blocked read, so each read runs in its own small thread and the
    caller only waits `hash_timeout_sec` for it. A file that is already being read is never
    read a second time (one in-flight read per path), and a late answer is still cached.
    """

    def __init__(self, hash_timeout_sec: float = _HASH_TIMEOUT_SEC) -> None:
        if not math.isfinite(hash_timeout_sec) or hash_timeout_sec <= 0:
            raise ValueError("hash_timeout_sec must be positive and finite")
        self._timeout = hash_timeout_sec
        self._cache: OrderedDict[_CacheKey, str] = OrderedDict()
        self._cache_lock = Lock()  # guards the dict only, never held while a file is read
        self._inflight: dict[Path, asyncio.Future[str | None]] = {}

    async def sha256(self, path: Path) -> str | None:
        """Return the digest, or None if it is unknown, unreadable or did not arrive in time."""
        pending = self._inflight.get(path) or self._start_read(path)
        try:
            return await asyncio.wait_for(asyncio.shield(pending), self._timeout)
        except TimeoutError:
            log.warning("hash_timeout")
            return None

    def _start_read(self, path: Path) -> asyncio.Future[str | None]:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[str | None] = loop.create_future()
        self._inflight[path] = future

        def settle(digest: str | None) -> None:
            self._inflight.pop(path, None)
            if not future.done():
                future.set_result(digest)

        def work() -> None:
            try:
                digest = self._hash_file(path)
            except Exception:  # A failed read means "unknown", never a crash of the guard.
                digest = None
            with suppress(RuntimeError):  # The loop may already be closed at shutdown.
                loop.call_soon_threadsafe(settle, digest)

        try:
            Thread(target=work, name="ogk-hash", daemon=True).start()
        except RuntimeError:  # The OS refused a new thread.
            settle(None)
        return future

    def _hash_file(self, path: Path) -> str | None:
        """Runs on a worker thread. Only the cache dictionary is locked, not the file read."""
        try:
            metadata = path.stat()
            if not stat.S_ISREG(metadata.st_mode):
                return None
            if metadata.st_size > _MAX_HASH_BYTES:
                log.debug("hash_skipped_large")
                return None
            # mtime alone can be set by the child. The change time (POSIX) / creation time
            # (Windows) and the file id move when a file is rewritten or replaced.
            key = (path, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_ino)
            with self._cache_lock:
                if key in self._cache:
                    self._cache.move_to_end(key)
                    return self._cache[key]
            digest = self._read_hash(path, metadata)
        except (OSError, ValueError):
            return None
        if digest is not None:
            with self._cache_lock:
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
            # Ask the PATH again, exactly as the first stat did. `os.fstat` on the open handle
            # reports a different "ctime" than `path.stat()` on Windows (change time versus
            # creation time), which made every hash fail there (found on the Windows 10 machine).
            current = path.stat()
            same_file = (current.st_ino, current.st_mtime_ns, current.st_ctime_ns, current.st_size) == (
                metadata.st_ino,
                metadata.st_mtime_ns,
                metadata.st_ctime_ns,
                metadata.st_size,
            )
            if remaining or not same_file:
                return None
        return digest.hexdigest()


class SystemPathGuard:
    """Keep system and agent processes safe even if a policy would block them.

    Why path-based: the name of a process is whatever the child chose to call the file,
    so a name alone must never grant protection (a blocked game renamed `explorer.exe`
    would then be immortal). Protection comes from WHERE the image lives.
    """

    def __init__(
        self,
        system_root: str | Path | None = None,
        own_roots: Iterable[str | Path] | None = None,
        critical_names: Iterable[str] = _CRITICAL_NAMES,
        environ: Mapping[str, str] | None = None,
        owner_of: FileOwnerReader | None = None,
    ) -> None:
        self._owner_of = owner_of
        if own_roots is None:
            own_roots = (Path(sys.executable).parent, Path(__file__).resolve().parents[1])
        self._system_root = self._normal_path(
            _resolve_system_root(system_root, os.environ if environ is None else environ)
        )
        self._own_roots = tuple(self._normal_path(root) for root in own_roots)
        self._critical_names = frozenset(name.casefold() for name in critical_names)

    @staticmethod
    def _normal_path(path: str | Path) -> tuple[str, str]:
        """Use complete directory components so a lookalike folder cannot match."""
        native = os.fspath(path)
        if os.name != "nt" and ntpath.splitdrive(native)[0] and not native.startswith("/"):
            # Paths with drive letters can be compared in tests on a non-Windows host.
            return ntpath.normpath(native).casefold(), "\\"
        return os.path.realpath(native).casefold(), os.sep

    @staticmethod
    def _is_under(resolved: str, separator: str, root: tuple[str, str]) -> bool:
        base, style = root
        return style == separator and (resolved == base or resolved.startswith(base.rstrip(style) + style))

    def is_protected(self, path: str | Path, name: str) -> bool:
        """Use resolved paths so links and parent segments cannot hide a protected image.

        A critical name (`lsass.exe`, `explorer.exe` ...) counts only for an image inside the
        system root. Everything there is already protected, so the list is a second, explicit
        statement of intent; outside the system root the name proves nothing.
        """
        try:
            resolved, separator = self._normal_path(path)
        except (OSError, ValueError):
            return True  # Fail closed: an image that cannot be examined is never ended.
        under_root = self._is_under(resolved, separator, self._system_root)
        if under_root and name.casefold() in self._critical_names and self._in_system_folder(resolved, separator):
            return True  # Whoever owns the file: an administrator may have restored it under a personal account.
        in_system = under_root and self._owned_by_system(path)
        return in_system or any(self._is_under(resolved, separator, root) for root in self._own_roots)

    def _in_system_folder(self, resolved: str, separator: str) -> bool:
        """True for the folders where Windows keeps its own programs, and no folder below them."""
        base = self._system_root[0].rstrip(separator)
        folder = resolved.rsplit(separator, 1)[0]
        return folder in {base, base + separator + "system32", base + separator + "syswow64"}

    def _owned_by_system(self, path: str | Path) -> bool:
        """Under the system root, only files that a trusted account owns count as system files.

        A standard user can create files in a few folders there (`Temp`, `Tasks`, ...), and a
        copy of a blocked app made by the child is owned by the child. If the owner cannot be
        read the file stays protected (fail closed); without a reader every file counts.
        """
        if self._owner_of is None:
            return True
        try:
            owner = self._owner_of(os.fspath(path))
        except Exception:
            return True
        return owner is None or owner in TRUSTED_FILE_OWNERS


def _resolve_system_root(explicit: str | Path | None, environ: Mapping[str, str]) -> str | Path:
    """Pick the Windows folder: argument, then %SystemRoot%, then %windir%, then C:\\Windows.

    Why a chain: with no system root at all the guard would protect nothing, and the next
    policy could then end `svchost.exe`. An empty answer is therefore an error, not a default.
    """
    for candidate in (explicit, environ.get("SystemRoot"), environ.get("windir"), _FALLBACK_SYSTEM_ROOT):
        if candidate is not None and os.fspath(candidate).strip():
            return candidate
    raise ValueError("system_root_unknown")


def _is_service_account(user: str) -> bool:
    """True for the built-in service identities, with or without the `NT AUTHORITY\\` prefix."""
    name = user.strip().casefold()
    name = name.removeprefix("nt authority\\")
    return name in _SERVICE_ACCOUNTS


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


@dataclass(frozen=True, slots=True)
class _Plan:
    """A decision to end one process, plus the facts it rests on so they can be re-checked."""

    path: Path
    policy: Policy
    budgets: BudgetView
    decision: Decision
    subject: str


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
        session_info: SessionInfo | None = None,
        rescan_interval_sec: float = _RESCAN_INTERVAL_SEC,
    ) -> None:
        if not math.isfinite(rescan_interval_sec) or rescan_interval_sec <= 0:
            raise ValueError("rescan_interval_sec must be positive and finite")
        super().__init__(bus, ctx)
        self._rescan_interval = rescan_interval_sec
        self._factory = monitor_factory
        self._hasher = hasher
        self._gate = gate
        self._path_guard = path_guard
        self._policy_provider = policy_provider
        self._sessions = session_info
        self._policy: Policy | None = None
        self._budgets = _ExhaustedBudgets()
        self._scope = ProfileScope()
        self._use_poll = False
        self._monitor: ProcessMonitor | None = None
        self._watcher: asyncio.Task[None] | None = None
        self._scan: asyncio.Task[None] | None = None
        self._reconciler: asyncio.Task[None] | None = None
        self._scan_needed = False
        self._termination: asyncio.Future[bool] | None = None
        self._reports: set[asyncio.Task[None]] = set()
        self._detail = ""
        self._monitor_failed = False
        self._lifecycle = asyncio.Lock()
        self._evaluation = asyncio.Lock()
        # The Supervisor restarts the same instance, so listeners are registered once.
        bus.subscribe(ActiveProfileChanged, self._on_profile)
        bus.subscribe(PolicyActivated, self._on_policy)
        bus.subscribe(BudgetsChanged, self._on_budgets_changed)
        bus.subscribe(BudgetExhausted, self._on_budget_exhausted)
        bus.subscribe(ForegroundReported, self._on_foreground)
        bus.subscribe(TrayConnected, self._on_tray_connected)

    async def start(self) -> None:
        """Let the Supervisor retry with polling if the preferred monitor fails."""
        async with self._lifecycle:
            if self._monitor is not None:
                if self._watcher is not None:
                    return  # already running
                await self._discard_monitor(self._monitor)  # left over from an interrupted cleanup
            # Ask for the policy first: if this fails, no monitor has been opened yet.
            if self._policy is None and self._policy_provider is not None:
                self._policy = self._policy_provider()
            monitor = self._monitor = await self._open_monitor()
            self._monitor_failed = False
            self._watcher = asyncio.create_task(self._consume(monitor))
            self._reconciler = asyncio.create_task(self._reconcile())
            self._request_scan()

    async def _open_monitor(self) -> ProcessMonitor:
        """Return a started monitor, or stop the half-started one and report the failure.

        The caller stores the monitor only after this returns. A monitor stored too early would
        make the next `start()` believe the guard is already running and do nothing.
        """
        kind = "poll" if self._use_poll else "wmi"
        self._detail = f"monitor={kind}"
        monitor: ProcessMonitor | None = None
        try:
            monitor = self._factory(kind)
            self._detail = f"monitor={monitor.kind}"
            await monitor.start()
        except (Exception, asyncio.CancelledError):
            self._monitor_failed = self._use_poll = True
            if monitor is not None:
                await self._discard_monitor(monitor)
            raise
        return monitor

    async def _discard_monitor(self, monitor: ProcessMonitor) -> None:
        """Stop a half-started monitor and forget it only once that has finished.

        A second cancellation can interrupt the `await`. The reference then stays in
        `self._monitor`, so the next `stop()` finds the monitor and stops it again.
        """
        self._monitor = monitor
        with suppress(Exception):  # The start error is the one worth reporting.
            await monitor.stop()
        self._monitor = None

    async def stop(self) -> None:
        """Cancel observation first, then let any committed termination finish reporting."""
        async with self._lifecycle:
            monitor, self._monitor = self._monitor, None
            tasks = [task for task in (self._watcher, self._scan, self._reconciler) if task is not None]
            self._watcher = self._scan = self._reconciler = None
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

    async def _reconcile(self) -> None:
        """Look at every running process once per interval, whatever the monitor reported.

        Why: start events are best effort. A WMI buffer can overflow, an event can be lost,
        or a burst of short processes can push a blocked app far down the queue. This slow
        safety net bounds how long such an app can live. It reuses `_request_scan`, so it
        merges with scans already pending and costs little (hashes are cached).
        """
        while True:
            await asyncio.sleep(self._rescan_interval)
            self._request_scan()

    async def _on_profile(self, event: ActiveProfileChanged) -> None:
        """Another child (or none) is at the PC: the previous rules must not end anything."""
        if self._scope.switch(event):
            self._policy, self._budgets = None, _ExhaustedBudgets()
            self._scan_needed = False
        else:
            self._request_scan()  # same child, new session: the gate was closed until now

    async def _on_policy(self, event: PolicyActivated) -> None:
        if not self._scope.accepts(event.policy.child_id):
            return
        self._scope.learn(event.policy.child_id)
        self._policy = event.policy
        self._request_scan()

    async def _on_tray_connected(self, _event: TrayConnected) -> None:
        # While the gate was closed nothing was ended: look at the running programs again now.
        self._request_scan()

    async def _on_budgets_changed(self, event: BudgetsChanged) -> None:
        if not self._scope.accepts(event.child_id):
            return
        self._budgets = _ExhaustedBudgets(frozenset(event.exhausted))
        self._request_scan()

    async def _on_budget_exhausted(self, event: BudgetExhausted) -> None:
        if not self._scope.accepts(event.child_id):
            return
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

    def _may_end(self, start: ProcessStart, decision: Decision) -> bool:
        """Say whether a blocked process may be ended right now (NT1 gate and ownership).

        The decision itself was already made; this only decides whether to ACT on it. Every
        refusal is logged at DEBUG as a code, never with the user name or path (NT2).
        """
        if not self._gate.is_open:
            log.debug("app_block_gate_closed", reason_code=decision.reason_code)
            return False
        if not self._is_childs_process(start):
            log.debug("app_block_out_of_scope", reason_code=decision.reason_code)
            return False
        return True

    def _is_childs_process(self, start: ProcessStart) -> bool:
        """True only for a process in the active console session, owned by a real user.

        Used to decide what may be ended and which process sets the foreground category.

        Why: services and other accounts also run programs. A rule written for the child must
        never end the parent's browser (another session) or Windows software outside the
        Windows folder (session 0, SYSTEM / LOCAL SERVICE / NETWORK SERVICE). When the session
        or the owner is unknown we cannot prove the process is the child's, so we keep it.
        Without a session lookup (unit tests only) the check is off.
        """
        if self._sessions is None:
            return True
        active = self._sessions.active_console_session()
        if active is None or active == 0 or start.session_id != active:
            return False
        return start.user is not None and not _is_service_account(start.user)

    async def _enforce(self, monitor: ProcessMonitor, start: ProcessStart) -> None:
        """Decide without holding the lock, then re-check and end under it.

        Reading a file can be slow. If the lock were held meanwhile, one slow file would stop
        every other block. So the slow part (path lookup, hash, decision) runs lock-free, and
        only the short final part (re-check, end the process) is serialised, which still
        guarantees that a start event and a scan cannot both end the same process.
        """
        plan = await self._plan(monitor, start)
        if plan is None:
            return
        async with self._evaluation:
            await self._end_if_unchanged(monitor, start, plan)

    async def _plan(self, monitor: ProcessMonitor, start: ProcessStart) -> _Plan | None:
        """Work out whether this process should be ended, remembering what the answer rests on."""
        policy, budgets = self._policy, self._budgets  # Snapshot first: the re-check compares to it.
        if policy is None:
            return None
        path = await asyncio.to_thread(self._killable_path, monitor, start)
        if path is None:
            return None
        proc = self._process_info(start, await self._hasher.sha256(path))
        if proc is None:
            return None
        decision = policy.evaluate_app(proc, budgets)
        if decision.verdict != Verdict.BLOCK or not self._may_end(start, decision):
            return None
        subject = subject_for(_matching_rule(policy, proc) or decision, proc.exe_name)
        return _Plan(path, policy, budgets, decision, subject)

    async def _end_if_unchanged(self, monitor: ProcessMonitor, start: ProcessStart, plan: _Plan) -> None:
        """Act on the decision only if nothing it rested on has changed in the meantime."""
        current_path = await asyncio.to_thread(self._killable_path, monitor, start)
        if current_path != plan.path or self._policy is not plan.policy or self._budgets != plan.budgets:
            return  # The change that caused this has also requested a new scan.
        if not self._may_end(start, plan.decision):
            return
        self._termination = asyncio.get_running_loop().run_in_executor(
            None, monitor.terminate, start.pid, start.create_time
        )
        report = asyncio.create_task(self._report_termination(self._termination, plan))
        self._track(report)
        await asyncio.shield(report)
        self._termination = None

    def _track(self, task: asyncio.Task[None]) -> None:
        """Keep a reference: asyncio holds running tasks only weakly."""
        self._reports.add(task)
        task.add_done_callback(self._reports.discard)

    async def _report_termination(self, termination: asyncio.Future[bool], plan: _Plan) -> None:
        """Report a confirmed exit even if shutdown cancelled the watcher that started it.

        The publish is a separate task: a slow subscriber (for example the tray pipe) must not
        keep the evaluation lock, and a subscriber may itself call `stop()`.
        """
        try:
            terminated = await termination
        except Exception:
            log.warning("app_terminate_failed")
            return
        if terminated:
            decision, policy = plan.decision, plan.policy  # the rules that ended it, not today's
            event = AppBlocked(
                plan.subject,
                decision.category,
                decision.reason_code,
                decision.set_by,
                child_id=policy.child_id,
                policy_id=policy.policy_id,
            )
            self._track(asyncio.create_task(self.bus.publish(event)))

    async def _on_foreground(self, event: ForegroundReported) -> None:
        """Resolve duplicate names by start time so the current app gets the right budget."""
        monitor, watcher = self._monitor, self._watcher
        if monitor is None or watcher is None:
            return
        epoch = self._scope.epoch
        category = await self._foreground_category(monitor, event.exe_name)
        # The category came from one child's rules: it must not be charged to the next child.
        if self._watcher is watcher and epoch == self._scope.epoch:
            await self.bus.publish(ForegroundChanged(event.exe_name, category))

    async def _foreground_category(self, monitor: ProcessMonitor, name: str) -> str:
        """Read the image before matching so a renamed app still counts toward its category."""
        policy = self._policy  # Snapshot first: it can be replaced while the file is hashed.
        if policy is None:
            return "uncategorized"
        snapshot = await asyncio.to_thread(monitor.running)
        # Only the child's own processes count: another account may run a program of the same
        # name, and its category would charge the child's budget for the wrong thing.
        start = max(
            (c for c in snapshot if c.name.casefold() == name.casefold() and self._is_childs_process(c)),
            key=lambda candidate: candidate.create_time,
            default=None,
        )
        if start is None:
            return "uncategorized"
        path = await asyncio.to_thread(monitor.exe_path, start.pid, start.create_time)
        if path is None:
            return "uncategorized"
        proc = self._process_info(start, await self._hasher.sha256(path))
        return policy.evaluate_app(proc, self._budgets).category if proc else "uncategorized"
