"""Operator CLI of the server (no admin account exists; spec T-085 §3.10 item 2).

Run on the server host as the service user, with the server's ``OGK_*`` environment::

    sudo -u ogk uv run python tools/ogk_admin.py list-devices
    sudo -u ogk uv run python tools/ogk_admin.py revoke-device <device-id>
    sudo -u ogk uv run python tools/ogk_admin.py unlock-parent      # then type the email
    echo lan@example.test | sudo -u ogk uv run python tools/ogk_admin.py reset-limit

``unlock-parent`` and ``reset-limit`` read the email from standard input, never from the command
line: an argument would land in the sudo log, ``ps`` and the shell history (privacy review of
T-050, spec T-085 D7). ``reset-limit`` lets one address get signup or reset mail again: it deletes
the used and expired link rows the per-address and per-account limits count, keeps a live link, and
sends nothing.

Every change is audited as actor ``system`` with ``via = "cli"`` and ``operator = $SUDO_USER``.
Nothing printed or logged contains an email, a hash, a token or a code. Later tasks add
``verify-audit`` (T-047), ``delete-account`` (T-046), ``disable-totp`` (T-099).

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import uuid
from typing import TextIO

from ogk_server.application.operator import ListDevices, ResetMailLimits, RevokeDevice, UnlockParent
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import LOOKUP_KEY_LEN, Settings, load_raw_key


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ogk_admin", description="OGK server operator commands.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list-devices", help="id, status and last_seen of every device")
    revoke = commands.add_parser("revoke-device", help="revoke one device (it must pair again)")
    revoke.add_argument("device_id", type=uuid.UUID)
    commands.add_parser("unlock-parent", help="clear the failed-login lock of one account (email on stdin)")
    commands.add_parser("reset-limit", help="let one address get signup or reset mail again (email on stdin)")
    return parser.parse_args(argv)


EMAIL_COMMANDS = frozenset({"unlock-parent", "reset-limit"})


async def _run(args: argparse.Namespace, settings: Settings, email: str = "") -> list[str]:
    db = Database(settings.database_url)
    clock = SystemClock()
    sudo_user = os.environ.get("SUDO_USER")
    try:
        if args.command == "list-devices":
            devices = await ListDevices(SqlUnitOfWork(db.read_sessions, clock, read_only=True))()
            return [f"{d.id}  {d.status}  {d.last_seen.isoformat() if d.last_seen else '-'}" for d in devices]
        uow = SqlUnitOfWork(db.sessions, clock)
        if args.command == "revoke-device":
            changed = await RevokeDevice(uow, sudo_user)(args.device_id)
            return [
                f"revoked {args.device_id} (the server refuses it within 30 s and closes its open WebSocket within 30 s)"
                if changed
                else f"no active device {args.device_id}"
            ]
        emails = EmailHasher(load_raw_key(settings.lookup_key_file, LOOKUP_KEY_LEN))
        if args.command == "reset-limit":
            await ResetMailLimits(uow, emails, clock, sudo_user)(email)
            return ["done: this address can get signup or reset mail again once its live link, if any, expires"]
        await UnlockParent(uow, emails, sudo_user)(email)
        return ["done: if this account was locked, it is unlocked"]  # same line for an unknown email
    finally:
        await db.dispose()


def _read_email(stdin: TextIO) -> str:
    if stdin.isatty():
        print("parent email: ", end="", file=sys.stderr, flush=True)
    return stdin.readline().strip()


def main(argv: list[str] | None = None, stdin: TextIO | None = None) -> int:
    args = _parse(argv)
    email = ""
    if args.command in EMAIL_COMMANDS:
        email = _read_email(stdin or sys.stdin)
        if not email:
            print("ogk_admin: no email on standard input", file=sys.stderr)
            return 2
    for line in asyncio.run(_run(args, Settings(), email)):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
