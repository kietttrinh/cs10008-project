"""Development signer: makes a key pair, `keys.json` and a signed `policy.json` for local tests.

This is a development tool, not part of the installer. The real signer lives in the server
(SV-Server, T-012); until it exists, this stand-in lets the agent be run and demonstrated
stand-alone. A key made here is a DEVELOPMENT key and must never be trusted on a real PC.

Example (Windows VM, as Administrator):
    uv run python apps/agent/devkit/sign_policy.py --version 1 --block-domain blocked-1.example \
        --out C:\\ProgramData\\OGK

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from ogk_agent.store.pinned_keys import dump_public_key
from ogk_core.crypto.signing import sign
from ogk_core.domain.schedule import Schedule

DEV_CHILD_ID = "00000000-0000-4000-8000-0000000000c1"
DEFAULT_ISSUED_AT = "2026-01-01T00:00:00Z"  # fixed on purpose: same arguments give byte-identical output
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _iso(text: str) -> datetime:
    try:
        return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use the form 2026-01-01T00:00:00Z") from exc


def _budget(text: str) -> tuple[str, int | None]:
    """Parse CATEGORY:MIN. `unlimited` becomes None, which the policy body writes as null."""
    category, _, minutes = text.partition(":")
    if not category or not minutes:
        raise argparse.ArgumentTypeError("use CATEGORY:MIN or CATEGORY:unlimited")
    if minutes == "unlimited":
        return category, None
    if not minutes.isdigit():
        raise argparse.ArgumentTypeError("MIN must be a whole number or 'unlimited'")
    return category, int(minutes)


def _app(text: str) -> tuple[str, str]:
    """Parse EXE:SHA256. rpartition keeps a colon inside the name harmless; the hash must be 64 hex characters."""
    name, _, digest = text.rpartition(":")
    if not name or not _SHA256_RE.fullmatch(digest):
        raise argparse.ArgumentTypeError("use EXE:SHA256 (64 hex characters)")
    return name, digest.lower()


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Create keys.json and a signed policy.json (development tool).")
    p.add_argument("--out", type=Path, default=Path("dev-out"), help="output folder (default ./dev-out)")
    p.add_argument("--version", type=_positive, default=1)
    p.add_argument("--child-id", default=DEV_CHILD_ID, help=f"default: the fixed dev id {DEV_CHILD_ID}")
    p.add_argument("--kid", default="dev-1")
    p.add_argument("--block-domain", action="append", default=[], metavar="D", help="repeatable; use *.example/*.test")
    p.add_argument("--allow-domain", action="append", default=[], metavar="D", help="repeatable")
    p.add_argument("--block-app", action="append", default=[], type=_app, metavar="EXE:SHA256", help="repeatable")
    p.add_argument("--quota-weekday", type=_non_negative, default=90, metavar="MIN")
    p.add_argument("--quota-weekend", type=_non_negative, default=150, metavar="MIN")
    p.add_argument("--budget", action="append", default=[], type=_budget, metavar="CATEGORY:MIN", help="repeatable")
    p.add_argument("--expires-in-days", type=_positive, default=7)
    p.add_argument("--issued-at", type=_iso, default=_iso(DEFAULT_ISSUED_AT), metavar="ISO")
    p.add_argument("--now", action="store_true", help="use the PC clock as issued-at (output is then not reproducible)")
    p.add_argument("--tz", default="Asia/Ho_Chi_Minh")
    p.add_argument("--set-by", default="Parent")
    p.add_argument("--night-lock", action="store_true", help="schedule closed 22:00-06:00 instead of always open")
    p.add_argument("--key-file", type=Path, help="reuse (or create) a development private key at this path")
    p.add_argument("--tamper", action="store_true", help="change one character of the body AFTER signing")
    return p


def _load_or_create_key(path: Path | None) -> Ed25519PrivateKey:
    """No path: a throw-away key. A path: reuse it, or create it (mode 0600, never overwrite): one identity."""
    if path is None:
        return Ed25519PrivateKey.generate()
    if path.exists():
        try:
            return Ed25519PrivateKey.from_private_bytes(base64.b64decode(path.read_text(encoding="ascii").strip()))
        except (ValueError, binascii.Error) as exc:
            raise SystemExit(f"error: {path} is not a development key file") from exc
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(seed).decode("ascii") + "\n")
    print(f"WARNING: created a development key at {path}. It is for tests only; never use it on a real PC.")
    return key


def _build_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the policy body exactly as docs/en/02_ARCHITECTURE.md section 6.2 shows it."""
    issued = datetime.now(UTC).replace(microsecond=0) if args.now else args.issued_at
    schedule = (Schedule.night_lock() if args.night_lock else Schedule.all_open()).to_b64()
    apps = [
        {"sha256": digest, "name": name, "category": "uncategorized", "verdict": "block"}
        for name, digest in args.block_app
    ]
    domains = [{"suffix": d, "category": "uncategorized", "verdict": "block"} for d in args.block_domain]
    domains += [{"suffix": d, "category": "education", "verdict": "allow"} for d in args.allow_domain]
    return {
        "policy_id": str(uuid.uuid5(uuid.UUID(DEV_CHILD_ID), f"{args.child_id}/{args.version}")),
        "child_id": args.child_id,
        "version": args.version,
        "issued_at": issued.strftime(_TIME_FORMAT),
        "expires_at": (issued + timedelta(days=args.expires_in_days)).strftime(_TIME_FORMAT),
        "tz": args.tz,
        "quota_min": {"weekday": args.quota_weekday, "weekend": args.quota_weekend},
        "schedule": {"weekday": schedule, "weekend": schedule},
        "budgets": [{"category": c, "minutes": m} for c, m in args.budget],
        "apps": apps,
        "domains": domains,
        "category_verdicts": {"adult": "block", "uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": args.set_by, "at": issued.strftime(_TIME_FORMAT)},
    }


def _tamper(envelope: dict[str, Any]) -> None:
    """Change the first character of policy_id: the file still looks fine, the signature no longer matches."""
    policy_id = envelope["body"]["policy_id"]
    envelope["body"]["policy_id"] = ("1" if policy_id[0] == "0" else "0") + policy_id[1:]


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns the exit code instead of exiting, so tests can call it.

    Owner: SV-Client · Task: T-010
    """
    args = _parser().parse_args(argv)
    if args.out.exists() and not args.out.is_dir():
        print(f"error: --out {args.out} exists and is not a folder", file=sys.stderr)
        return 2
    key = _load_or_create_key(args.key_file)
    envelope = sign(key, _build_body(args), args.kid).model_dump(mode="json")
    if args.tamper:
        _tamper(envelope)
    args.out.mkdir(parents=True, exist_ok=True)
    keys_path, policy_path = args.out / "keys.json", args.out / "policy.json"
    keys_doc = {"keys": [{"kid": args.kid, "public_key": dump_public_key(key.public_key())}]}
    keys_path.write_text(json.dumps(keys_doc, indent=2) + "\n", encoding="utf-8")
    policy_path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {keys_path}")
    print(f"wrote {policy_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
