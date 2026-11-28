"""Console debug mode: run the real agent in the foreground, without the SCM.

    python -m ogk_agent.service debug      (stop with Ctrl+C)

It uses the same `ServiceHost` as the Windows service, with `ConsoleServiceControl`
instead of pywin32, so it works on any OS and shows the exact state sequence the SCM
would see. It prints codes only (`key=value`), never paths or other data.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import TextIO

from ogk_agent.service.host import AgentLike, ServiceHost, ServiceState

# Same default as the Windows service; the agent's own budget wins if it is larger.
_STOP_TIMEOUT_S = 8.0


class ConsoleServiceControl:
    """`ServiceControl` port that prints each report and log code on one line.

    Owner: SV-Client · Task: T-013
    """

    def __init__(self, out: TextIO = sys.stdout) -> None:
        self._out = out

    def report(self, state: ServiceState, checkpoint: int = 0, wait_hint_ms: int = 0, exit_code: int = 0) -> None:
        self._print(f"state={state.value} checkpoint={checkpoint} exit_code={exit_code}")

    def log_info(self, code: str) -> None:
        self._print(f"info={code}")

    def log_error(self, code: str) -> None:
        self._print(f"error={code}")

    def _print(self, line: str) -> None:
        print(line, file=self._out, flush=True)


def run_console(
    agent_factory: Callable[[], AgentLike],
    *,
    out: TextIO = sys.stdout,
    wait_slice: float = 0.5,
) -> int:
    """Run the agent until Ctrl+C or until it ends; return 0, or 1 if it failed.

    The wait is cut into short slices because on Windows a Ctrl+C is only noticed
    by Python between two calls, never in the middle of one long wait.

    Owner: SV-Client · Task: T-013
    """
    host = ServiceHost(agent_factory, ConsoleServiceControl(out))
    try:
        host.start()
        while not host.wait(wait_slice):
            pass
    except KeyboardInterrupt:
        print("info=ctrl_c", file=out, flush=True)
    finally:
        host.stop(host.stop_budget(_STOP_TIMEOUT_S))
    return host.exit_code
