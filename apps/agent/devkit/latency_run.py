"""Measure how long an urgent command takes: post to the dev server, wait for the acknowledgement.

A development tool, never packaged. Latency is `acked_at - issued_at`; both come from the
server's clock, so the two PCs need no clock sync. It covers signing, the push, the agent's
checks, publishing on the agent bus and the acknowledgement. It does not prove that the screen
changed: watch the child PC for that.

Example (PowerShell, with the token that `dev_server.py` printed):
    $env:OGK_DEV_TOKEN = "<token>"
    uv run python apps/agent/devkit/latency_run.py --ca "$env:TEMP/ogk-ca/ca.pem" --count 20

Owner: SV-Client · Task: T-045
"""

from __future__ import annotations

import argparse
import math
import os
import ssl
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import httpx

TOKEN_VARIABLE = "OGK_DEV_TOKEN"  # noqa: S105 - the name of a variable, not a token
_POLL_S = 0.05


@dataclass
class Tally:
    """Outcome of a run. Only commands answered "done" count as latency samples."""

    latencies_ms: list[float] = field(default_factory=list)
    rejected: int = 0
    missing: int = 0


def percentile(values: Sequence[float], percent: int) -> float:
    """Nearest-rank percentile: a value that was really measured. With 20 samples p99 is the worst."""
    ordered = sorted(values)
    return ordered[math.ceil(percent * len(ordered) / 100) - 1]


def _wait_for_ack(client: httpx.Client, cmd_id: str, timeout_s: float) -> dict[str, str] | None:
    deadline = time.monotonic() + timeout_s
    while True:
        response = client.get("/dev/acks").raise_for_status()
        for ack in response.json()["acks"]:
            if ack["cmd_id"] == cmd_id:
                return dict(ack)
        if time.monotonic() >= deadline:
            return None
        time.sleep(_POLL_S)


def _measure_one(client: httpx.Client, order: dict[str, object], timeout_s: float, tally: Tally) -> None:
    body = client.post("/dev/commands", json=order).raise_for_status().json()["body"]
    ack = _wait_for_ack(client, body["cmd_id"], timeout_s)
    if ack is None:
        tally.missing += 1
    elif ack["result"] != "done":
        tally.rejected += 1
    else:
        elapsed = datetime.fromisoformat(ack["acked_at"]) - datetime.fromisoformat(body["issued_at"])
        tally.latencies_ms.append(elapsed.total_seconds() * 1000)


def _parse(argv: Sequence[str] | None, *, need_ca: bool) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Report p50 and p99 of urgent commands on the dev server.")
    parser.add_argument("--url", default="https://127.0.0.1:8443", help="Dev server address.")
    parser.add_argument("--ca", type=Path, help="ca.pem from make_dev_ca.py.")
    parser.add_argument("--token", default=os.environ.get(TOKEN_VARIABLE), help=f"Or set {TOKEN_VARIABLE}.")
    parser.add_argument("--kind", default="lock", choices=["lock", "unlock", "add_minutes", "refresh_policy", "purge"])
    parser.add_argument("--minutes", type=int, help="For add_minutes and unlock.")
    parser.add_argument("--device-id", help="Needed only when the server knows several devices.")
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=10.0, help="Seconds to wait for each acknowledgement.")
    args = parser.parse_args(argv)
    if not args.token:
        parser.error(f"give --token or set {TOKEN_VARIABLE}")
    if args.count < 1:
        parser.error("--count must be 1 or more")
    if need_ca and args.ca is None:
        parser.error("--ca is required: the server certificate is checked against the dev CA")
    return args


def _client(args: argparse.Namespace, transport: httpx.BaseTransport | None) -> httpx.Client:
    # trust_env=False: no proxy from the environment ever sees the admin token.
    verify: ssl.SSLContext | bool = True if args.ca is None else ssl.create_default_context(cafile=str(args.ca))
    return httpx.Client(
        base_url=args.url,
        headers={"X-Dev-Token": args.token},
        verify=verify,
        transport=transport,
        trust_env=False,
        timeout=10.0,
    )


def main(argv: Sequence[str] | None = None, *, transport: httpx.BaseTransport | None = None) -> int:
    """Exit code 0: every command was done. 1: some were refused or unanswered. 2: the server failed."""
    args = _parse(argv, need_ca=transport is None)
    order: dict[str, object] = {"kind": args.kind}
    order |= {} if args.minutes is None else {"minutes": args.minutes}
    order |= {} if args.device_id is None else {"device_id": args.device_id}
    tally = Tally()
    try:
        with _client(args, transport) as client:
            for _ in range(args.count):
                _measure_one(client, order, args.timeout, tally)
    except (httpx.HTTPError, OSError, KeyError, ValueError) as exc:
        print(f"dev_server_request_failed {type(exc).__name__}", file=sys.stderr)
        return 2
    done = len(tally.latencies_ms)
    print(f"sent={args.count} done={done} rejected={tally.rejected} missing={tally.missing}")
    if done:
        p50, p99 = percentile(tally.latencies_ms, 50), percentile(tally.latencies_ms, 99)
        print(f"p50_ms={p50:.0f} p99_ms={p99:.0f}")
    return 0 if done == args.count else 1


if __name__ == "__main__":
    raise SystemExit(main())
