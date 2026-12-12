r"""Test tool for threat S9: try to own `\\.\pipe\ogk` the way an impostor would.

* While the agent runs, this tool must be refused.
* Started BEFORE the agent, it holds the name; the agent must then report `pipe_squatted`
  and serve nothing.

Never packaged. Run from the repository root:
    .venv\Scripts\python.exe apps\agent\devkit\pipe_squat.py

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Awaitable, Callable, Sequence

from ogk_agent.ipc.pipe_server import PipeNameTaken, PipeServer


async def _until_interrupted() -> None:
    await asyncio.Event().wait()


async def squat(
    server: PipeServer,
    *,
    output: Callable[[str], None],
    hold: Callable[[], Awaitable[None]] = _until_interrupted,
) -> int:
    """Claim the name and hold it. Return 1 when someone else already owns it."""
    try:
        await server.start()
    except PipeNameTaken:
        output("pipe_squat: refused code=pipe_name_taken")
        return 1
    output("pipe_squat: holding the name; press Ctrl+C to release it")
    try:
        await hold()
    finally:
        await server.stop()
    return 0


def main(argv: Sequence[str] | None = None, *, platform: str = sys.platform) -> int:
    argparse.ArgumentParser(description="Try to take the OGK pipe name (test tool).").parse_args(argv)
    if platform != "win32":
        print("pipe_squat: windows_only")
        return 2
    from ogk_agent.platform.windows.pipe import WindowsPipeServer

    try:
        return asyncio.run(squat(WindowsPipeServer(), output=lambda line: print(line, flush=True)))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
