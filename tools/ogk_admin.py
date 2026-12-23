"""Operator CLI of the server (no admin account exists; spec T-085 §3.10 item 2).

Run on the server host as the service user, with the server's ``OGK_*`` environment::

    sudo -u ogk uv run python tools/ogk_admin.py list-devices
    sudo -u ogk uv run python tools/ogk_admin.py revoke-device <device-id>
    sudo -u ogk uv run python tools/ogk_admin.py unlock-parent      # then type the email
    sudo -u ogk uv run python tools/ogk_admin.py reset-limit        # then type the email
    sudo -u ogk uv run python tools/ogk_admin.py verify-audit [--anchor SEQ:HASH]

``unlock-parent`` and ``reset-limit`` read the email from standard input, never from the command
line: an argument would land in the sudo log, ``ps`` and the shell history (privacy review of
T-050, spec T-085 D7). Type it at the prompt: ``echo <email> |`` would put it in the shell history
too (review #145). ``reset-limit`` lets one address get signup or reset mail again: it deletes
the used and expired link rows the per-address and per-account limits count, keeps a live link, and
sends nothing.

``verify-audit`` walks the whole audit hash chain and prints only counts, sequence numbers and the
last hash (never an action, target, value, IP or id): exit 0 intact, 1 broken or with an append-only
trigger missing (it names the trigger). Note the printed
``seq:hash`` somewhere **outside** this server (cron + a host or store the organization owns) and
pass it as ``--anchor`` later: it also catches a rewritten or cut-off tail, which the chain alone
cannot (spec T-047 D8). A malformed anchor is a usage error (exit 2).

Every change is audited as actor ``system`` with ``via = "cli"`` and ``operator = $SUDO_USER``.
Nothing printed or logged contains an email, an email or password hash, a token or a code; the only
hashes printed are audit-chain row hashes from ``verify-audit``, which are integrity data, not secrets
(review #138). Later tasks add
``delete-account`` (T-046), ``disable-totp`` (T-099).

Owner: SV-Server · Task: T-047, T-050, T-085
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
import uuid
from typing import TextIO

from ogk_server.application.operator import (
    AuditVerification,
    ListDevices,
    ResetMailLimits,
    RevokeDevice,
    UnlockParent,
    VerifyAudit,
)
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import LOOKUP_KEY_LEN, Settings, load_raw_key

_ANCHOR = re.compile(r"(\d{1,18}):([0-9a-fA-F]{64})")


def _anchor(text: str) -> tuple[int, bytes]:
    """``SEQ:HASH`` as printed by ``verify-audit``: a positive sequence number and 64 hex digits."""
    found = _ANCHOR.fullmatch(text)
    if found is None or int(found[1]) < 1:
        raise argparse.ArgumentTypeError("expected SEQ:HASH (a sequence number, ':', 64 hex digits)")
    return int(found[1]), bytes.fromhex(found[2])


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ogk_admin", description="OGK server operator commands.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list-devices", help="id, status and last_seen of every device")
    revoke = commands.add_parser("revoke-device", help="revoke one device (it must pair again)")
    revoke.add_argument("device_id", type=uuid.UUID)
    commands.add_parser("unlock-parent", help="clear the failed-login lock of one account (email on stdin)")
    verify = commands.add_parser("verify-audit", help="check the audit hash chain (prints counts and hashes only)")
    verify.add_argument("--anchor", type=_anchor, metavar="SEQ:HASH", help="a seq:hash noted from an earlier run")
    commands.add_parser("reset-limit", help="let one address get signup or reset mail again (email on stdin)")
    return parser.parse_args(argv)


EMAIL_COMMANDS = frozenset({"unlock-parent", "reset-limit"})


def _verification_lines(result: AuditVerification) -> list[str]:
    report = result.report
    if not report.ok:
        lines = [f"audit chain BROKEN at seq {report.broken_seq}: {report.reason}"]
    elif report.rows == 0:
        lines = ["audit chain OK: 0 rows"]
    else:
        lines = [
            f"audit chain OK: {report.rows} rows, seq {report.first_seq}-{report.last_seq}, "
            f"last hash {report.last_hash.hex() if report.last_hash else ''}"
        ]
    if result.anchor_ok is not None:
        lines.append(
            f"anchor OK at seq {result.anchor_seq}"
            if result.anchor_ok
            else f"anchor mismatch at seq {result.anchor_seq}"
        )
    if result.missing_triggers:
        lines.append(f"append-only triggers MISSING: {', '.join(result.missing_triggers)}")
    return lines


async def _run(args: argparse.Namespace, settings: Settings, email: str = "") -> tuple[list[str], int]:
    """The lines to print and the exit code (``verify-audit`` exits 1 when something is wrong)."""
    db = Database(settings.database_url)
    clock = SystemClock()
    sudo_user = os.environ.get("SUDO_USER")
    try:
        if args.command == "list-devices":
            devices = await ListDevices(SqlUnitOfWork(db.read_sessions, clock, read_only=True))()
            return [f"{d.id}  {d.status}  {d.last_seen.isoformat() if d.last_seen else '-'}" for d in devices], 0
        if args.command == "verify-audit":
            result = await VerifyAudit(SqlUnitOfWork(db.read_sessions, clock, read_only=True))(args.anchor)
            return _verification_lines(result), 0 if result.ok else 1
        uow = SqlUnitOfWork(db.sessions, clock)
        if args.command == "revoke-device":
            changed = await RevokeDevice(uow, sudo_user)(args.device_id)
            return [
                f"revoked {args.device_id} (the server refuses it within 30 s and closes its open WebSocket within 30 s)"
                if changed
                else f"no active device {args.device_id}"
            ], 0
        emails = EmailHasher(load_raw_key(settings.lookup_key_file, LOOKUP_KEY_LEN))
        if args.command == "reset-limit":
            await ResetMailLimits(uow, emails, clock, sudo_user)(email)
            return ["done: this address can get signup or reset mail again once its live link, if any, expires"], 0
        await UnlockParent(uow, emails, sudo_user)(email)
        return ["done: if this account was locked, it is unlocked"], 0  # same line for an unknown email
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
    lines, code = asyncio.run(_run(args, Settings(), email))
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
