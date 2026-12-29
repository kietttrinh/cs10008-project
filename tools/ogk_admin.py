"""Operator CLI of the server (no admin account exists; spec T-085 §3.10 item 2).

Run on the server host as the service user, with the server's ``OGK_*`` environment::

    sudo -u ogk uv run python tools/ogk_admin.py list-devices
    sudo -u ogk uv run python tools/ogk_admin.py revoke-device <device-id>
    sudo -u ogk uv run python tools/ogk_admin.py unlock-parent      # then type the email
    sudo -u ogk uv run python tools/ogk_admin.py reset-limit        # then type the email
    sudo -u ogk uv run python tools/ogk_admin.py disable-totp       # then type the email
    sudo -u ogk uv run python tools/ogk_admin.py verify-audit [--anchor SEQ:HASH:DATE]
    sudo -u ogk uv run python tools/ogk_admin.py delete-account [--yes]   # then type the email

``unlock-parent``, ``reset-limit``, ``disable-totp`` and ``delete-account`` read the parent's email from standard input,
never from the command line: an argument would land in the sudo log, ``ps`` and the shell history
(privacy review of T-050, spec T-085 D7, spec T-046 D6). Type it at the prompt: ``echo <email> |``
would put it in the shell history too (review #145).

``reset-limit`` lets one address get signup or reset mail again: it deletes the used and expired link
rows the per-address and per-account limits count, keeps a live link, and sends nothing.

``disable-totp`` is for a parent who lost both the authenticator and the recovery codes (T-099). Check
who is asking first, in person or by calling a number the organization already holds, never by email
alone. If someone else may know the password, have the parent reset it **before** this command: it keeps
the password, so that person could log in and turn it on again. It turns two-step verification off, ends
every session and mails the parent, except through Gmail: the team's only third-party exception covers
signup and password-reset mail (CLAUDE.md), so in the demo the operator tells the parent directly.
An unknown email and an account without two-step verification print the same line (exit 1).

``delete-account`` without ``--yes`` only counts (children, devices, devices still active). With
``--yes`` it closes the account and erases the family's data, the same steps as the parent's own request
(spec T-125): the account can no longer log in, and every PC of the family gets a signed ``deprovision`` at
its next heartbeat. The server's hourly job deletes the record of ids that is left once every device is
revoked. **Note the device ids it prints**: after the erasure the email finds no account, so a second run
prints the same line as for an unknown email; ``list-devices`` shows the state of those ids. No mail is
sent: tell the parent yourself.

``verify-audit`` walks the whole audit hash chain and prints only counts, sequence numbers and the
last hash (never an action, target, value, IP or id): exit 0 intact, 1 broken or with an append-only
trigger missing (it names the trigger). Note the printed ``anchor to note: seq:hash:date`` somewhere
**outside** this server (cron + a host or store the organization owns) and pass it as ``--anchor``
later: it also catches a rewritten or cut-off tail, which the chain alone cannot (spec T-047 D8). The
date (the server's UTC day) lets an anchor older than a year be reported as "pruned by retention"
instead of a mismatch; a ``seq:hash`` without it never is (T-046). A malformed anchor is a usage error
(exit 2).

Every change is audited as actor ``system`` with ``via = "cli"`` and ``operator = $SUDO_USER``.
Nothing printed or logged contains an email, an email or password hash, a token or a code; the only
hashes printed are audit-chain row hashes from ``verify-audit``, which are integrity data, not secrets
(review #138).

Owner: SV-Server · Task: T-046, T-047, T-050, T-085, T-099, T-125
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
import uuid
from datetime import date
from typing import TextIO

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.operator import (
    AuditAnchor,
    AuditVerification,
    DeletionStatus,
    ListDevices,
    OperatorDisableTotp,
    RequestAccountDeletion,
    ResetMailLimits,
    RevokeDevice,
    TotpDisabled,
    UnlockParent,
    VerifyAudit,
)
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import is_gmail, smtp_sender
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import LOOKUP_KEY_LEN, Settings, load_raw_key, load_server_keys

_ANCHOR = re.compile(r"(\d{1,18}):([0-9a-fA-F]{64})(?::(\d{4}-\d{2}-\d{2}))?")
_ANCHOR_HELP = "expected SEQ:HASH[:DATE] (a sequence number, ':', 64 hex digits, optionally ':' and YYYY-MM-DD)"


def _anchor(text: str) -> AuditAnchor:
    """``SEQ:HASH:DATE`` as printed by ``verify-audit`` (``SEQ:HASH`` from older runs is accepted)."""
    found = _ANCHOR.fullmatch(text)
    if found is None or int(found[1]) < 1:
        raise argparse.ArgumentTypeError(_ANCHOR_HELP)
    try:
        noted_on = date.fromisoformat(found[3]) if found[3] else None
    except ValueError:
        raise argparse.ArgumentTypeError(_ANCHOR_HELP) from None
    return AuditAnchor(int(found[1]), bytes.fromhex(found[2]), noted_on)


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ogk_admin", description="OGK server operator commands.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list-devices", help="id, status and last_seen of every device")
    revoke = commands.add_parser("revoke-device", help="revoke one device (it must pair again)")
    revoke.add_argument("device_id", type=uuid.UUID)
    commands.add_parser("unlock-parent", help="clear the failed-login lock of one account (email on stdin)")
    delete = commands.add_parser("delete-account", help="delete one account and its data (email on stdin)")
    delete.add_argument("--yes", action="store_true", help="act; without it only count")
    verify = commands.add_parser("verify-audit", help="check the audit hash chain (prints counts and hashes only)")
    verify.add_argument("--anchor", type=_anchor, metavar="SEQ:HASH:DATE", help="the anchor noted from an earlier run")
    commands.add_parser("reset-limit", help="let one address get signup or reset mail again (email on stdin)")
    commands.add_parser(
        "disable-totp",
        help="turn off two-step verification (email on stdin); have the parent reset a leaked password first",
    )
    return parser.parse_args(argv)


EMAIL_COMMANDS = frozenset({"unlock-parent", "reset-limit", "disable-totp", "delete-account"})
NO_ACCOUNT = "no account to delete"


def _deletion_lines(status: DeletionStatus, confirmed: bool) -> list[str]:
    """Counts and device ids only (T-085 §3.10 item 2): no host name, child, email or name."""
    if status.nothing_to_do:
        return [NO_ACCOUNT]
    lines = [f"account: {status.children} children, {status.devices} devices, {len(status.waiting)} still active"]
    if not confirmed and not status.requested:
        return [*lines, "nothing changed: run again with --yes to delete this account"]
    lines.append(f"deletion requested: waiting for {len(status.waiting)} devices to clean up")
    if confirmed:
        done = "the family's data is erased" if status.erased else "NOT erased yet: the server finishes within the hour"
        lines.append(done)
    return [*lines, *(f"waiting  {device_id}" for device_id in status.waiting)]


def _totp_lines(result: TotpDisabled) -> list[str]:
    if not result.disabled:
        return ["nothing changed: no account with two-step verification"]
    mail = "the parent was told by mail" if result.mailed else "NO mail was sent: tell the parent yourself"
    return ["two-step verification is off and every session has ended", mail]


def _verification_lines(result: AuditVerification) -> list[str]:
    report = result.report
    if not report.ok:
        lines = [f"audit chain BROKEN at seq {report.broken_seq}: {report.reason}"]
    elif report.rows == 0:
        lines = ["audit chain OK: 0 rows"]
    else:
        last_hash = report.last_hash.hex() if report.last_hash else ""
        lines = [
            f"audit chain OK: {report.rows} rows, seq {report.first_seq}-{report.last_seq}, last hash {last_hash}",
            f"anchor to note: {report.last_seq}:{last_hash}:{result.today.isoformat() if result.today else ''}",
        ]
    if result.anchor_pruned:
        lines.append(f"anchor pruned by retention at seq {result.anchor_seq}")
    elif result.anchor_ok is not None:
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
            result = await VerifyAudit(SqlUnitOfWork(db.read_sessions, clock, read_only=True), clock)(args.anchor)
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
        if args.command == "disable-totp":
            texts = MailTexts(settings.mail_timezone, settings.operator_contact or "")
            cipher = AesGcmFieldCipher(load_server_keys(settings).data)
            mailer = None if is_gmail(settings.smtp_host) else smtp_sender(settings, clock)
            done = await OperatorDisableTotp(uow, emails, cipher, mailer, texts, clock, sudo_user)(email)
            return _totp_lines(done), 0 if done.disabled else 1
        if args.command == "delete-account":
            signer = _command_signer(settings)
            status = await RequestAccountDeletion(uow, signer, emails, clock, sudo_user)(email, args.yes)
            return _deletion_lines(status, args.yes), 0
        await UnlockParent(uow, emails, sudo_user)(email)
        return ["done: if this account was locked, it is unlocked"], 0  # same line for an unknown email
    finally:
        await db.dispose()


def _command_signer(settings: Settings) -> CommandSigner:
    """The server's policy key signs the ``deprovision`` commands, as in the server (02 §9)."""
    keys = load_server_keys(settings)
    return CommandSigner(Ed25519PolicySigner(keys.policy), AesGcmFieldCipher(keys.data))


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
