r"""The Windows pipe server: `\\.\pipe\ogk` with blocking calls kept off the event loop.

How it works
------------
There is exactly ONE pipe instance, created once with `FILE_FLAG_FIRST_PIPE_INSTANCE` and
reused for one client after another (connect, serve, disconnect). The access list lets an
interactive user read and write but not create instances, so nobody else can add a second
server end under this name while the service runs.

Waiting for a client, reading and writing block a thread. They run on this server's own
small thread pool, and each one also watches an "abort" signal. Closing sets the signal,
waits for the threads to leave the call and only then releases the handles: a handle is
never closed while a thread still uses it.

The Win32 calls are behind `NamedPipeApi`, so this logic is tested on every OS.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import PureWindowsPath
from time import monotonic, sleep
from typing import Any

import structlog

from ogk_agent.ipc.pipe_server import FrameEnd, PipeClosed, read_exactly, read_frame
from ogk_agent.platform.ports import NamedPipeApi, PipePeer
from ogk_agent.platform.windows.pipe_api import Win32PipeApi

log = structlog.get_logger()

_WORKERS = 3  # at most: one connect, or one read plus one write


class WindowsPipeConnection:
    """The client currently connected to the instance.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        api: NamedPipeApi,
        executor: ThreadPoolExecutor,
        pipe: object,
        peer: PipePeer,
        *,
        on_closed: Callable[[], None],
    ) -> None:
        self._api = api
        self._executor = executor
        self._pipe = pipe
        self._on_closed = on_closed
        self._peer = peer
        self._abort = api.new_signal()
        self._pending: set[asyncio.Future[Any]] = set()
        self._closing: asyncio.Task[None] | None = None

    @property
    def session_id(self) -> int | None:
        return self._peer.session_id

    @property
    def peer_pid(self) -> int | None:
        return self._peer.pid

    @property
    def peer_creation_time(self) -> int | None:
        return self._peer.creation_time

    async def read_frame(self) -> bytes | FrameEnd:
        return await read_frame(lambda size: read_exactly(self._read_some, size))

    async def send(self, data: bytes) -> None:
        if self._closing is not None:
            raise PipeClosed
        if not await self._call(self._api.write, self._pipe, data, self._abort):
            raise PipeClosed

    async def close(self) -> None:
        if self._closing is None:
            self._closing = asyncio.create_task(self._close(), name="ogk-pipe-close")
        await asyncio.shield(self._closing)  # a cancelled caller must not leave it half done

    async def _read_some(self, size: int) -> bytes | None:
        if self._closing is not None:
            return None
        piece: bytes | None = await self._call(self._api.read, self._pipe, size, self._abort)
        return piece

    async def _call(self, function: Callable[..., Any], *args: object) -> Any:
        future = asyncio.get_running_loop().run_in_executor(self._executor, function, *args)
        self._pending.add(future)
        future.add_done_callback(self._pending.discard)
        # Cancelling the waiter cannot stop the thread; `close` aborts it and waits for it.
        return await asyncio.shield(future)

    async def _close(self) -> None:
        self._api.signal(self._abort)
        await asyncio.gather(*self._pending, return_exceptions=True)
        try:
            self._api.disconnect(self._pipe)
            self._api.close(self._abort)
        finally:
            self._on_closed()


class _Instance:
    """Everything that exists between one `start` and the matching `stop`.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, api: NamedPipeApi) -> None:
        self.pipe = api.create()  # raises PipeNameTaken before anything else is allocated
        try:
            self.stop_signal = api.new_signal()
        except Exception:
            api.close(self.pipe)
            raise
        self.executor = ThreadPoolExecutor(max_workers=_WORKERS, thread_name_prefix="ogk-pipe")
        self.free = asyncio.Event()  # set while no client holds the instance
        self.free.set()
        self.accept_lock = asyncio.Lock()
        self.connecting: asyncio.Future[PipePeer | None] | None = None
        self.connection: WindowsPipeConnection | None = None
        self.last_refusal_log = float("-inf")


class WindowsPipeServer:
    """`PipeServer` on a real (or fake) `NamedPipeApi`.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, api: NamedPipeApi | None = None, *, image_path: PureWindowsPath | None = None) -> None:
        # Building the object touches no Windows API; `start` is the first call.
        self._api: NamedPipeApi = api if api is not None else Win32PipeApi(image_path=image_path)
        self._instance: _Instance | None = None

    async def start(self) -> None:
        if self._instance is None:
            self._instance = _Instance(self._api)

    async def accept(self) -> WindowsPipeConnection:
        instance = self._instance
        if instance is None:
            raise PipeClosed
        async with instance.accept_lock:
            await instance.free.wait()
            if self._instance is not instance:
                raise PipeClosed
            peer = await self._connect(instance)
            if peer is None or self._instance is not instance:
                raise PipeClosed
            try:
                instance.connection = WindowsPipeConnection(
                    self._api, instance.executor, instance.pipe, peer, on_closed=instance.free.set
                )
            except Exception:
                self._api.disconnect(instance.pipe)
                raise
            instance.free.clear()
            return instance.connection

    async def stop(self) -> None:
        instance, self._instance = self._instance, None
        if instance is None:
            return
        self._api.signal(instance.stop_signal)
        instance.free.set()  # wake an `accept` that waits for the instance
        if instance.connecting is not None:
            await asyncio.gather(instance.connecting, return_exceptions=True)
        if instance.connection is not None:
            await instance.connection.close()
        self._api.disconnect(instance.pipe)
        self._api.close(instance.stop_signal)
        self._api.close(instance.pipe)
        instance.executor.shutdown(wait=True)  # every call has returned, so this is immediate

    async def _connect(self, instance: _Instance) -> PipePeer | None:
        """Keep the worker result for the next accept if this waiter is cancelled."""
        if instance.connecting is None:
            instance.connecting = asyncio.get_running_loop().run_in_executor(
                instance.executor, self._accept_peer, instance
            )
        try:
            peer = await asyncio.shield(instance.connecting)
        except asyncio.CancelledError:
            raise
        except Exception:
            instance.connecting = None
            raise
        instance.connecting = None
        return peer

    def _accept_peer(self, instance: _Instance) -> PipePeer | None:
        """Free the sole pipe instance immediately if the client image is wrong."""
        refusals = 0
        while self._api.connect(instance.pipe, instance.stop_signal):
            peer = self._api.client_peer(instance.pipe)
            if peer is not None:
                return peer
            self._api.disconnect(instance.pipe)
            refusals += 1
            now = monotonic()
            if now - instance.last_refusal_log >= 10:
                log.warning("pipe_peer_refused", code="peer_unverified", count=refusals)
                instance.last_refusal_log = now
            if refusals > 20:
                sleep(0.05)
        return None
