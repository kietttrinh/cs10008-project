"""Development signer: makes a key pair, `keys.json` and a signed `policy.json` for local tests.

This is a development tool, not part of the installer. The real signer lives in the server
(SV-Server, T-012); until it exists, this stand-in lets the agent be run and demonstrated
stand-alone. A key made here is a DEVELOPMENT key and must never be trusted on a real PC.

Example (PowerShell on a test VM):
    uv run python apps/agent/devkit/sign_policy.py --version 1 --block-domain blocked-1.example --out "$env:TEMP/ogk"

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
from ogk_agent.store.pinned_keys import PinnedKeysError, dump_public_key, load_pinned_keys
from ogk_core.crypto.signing import sign
from ogk_core.domain.policy_parser import PolicyParseError, parse_policy_body
from ogk_core.domain.schedule import Schedule

DEV_CHILD_ID = "00000000-0000-4000-8000-0000000000c1"
_KID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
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
    p.add_argument("--issued-at", type=_iso, metavar="ISO", help="fixed UTC timestamp for reproducible output")
    p.add_argument("--now", action="store_true", help="use the current UTC time (default if --issued-at is omitted)")
    p.add_argument("--tz", default="Asia/Ho_Chi_Minh")
    p.add_argument("--set-by", default="Parent")
    p.add_argument("--night-lock", action="store_true", help="schedule closed 22:00-06:00 instead of always open")
    p.add_argument("--key-file", type=Path, help="reuse (or create) a development private key at this path")
    p.add_argument("--force", action="store_true", help="allow replacing keys.json if it contains a different key")
    p.add_argument("--tamper", action="store_true", help="change one character of the body AFTER signing")
    return p


def _load_key(path: Path) -> Ed25519PrivateKey:
    """Reuse the saved key so a new policy can be verified with the same pinned key."""
    try:
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(path.read_text(encoding="ascii").strip()))
    except (ValueError, binascii.Error) as exc:
        raise SystemExit(f"error: {path} is not a development key file") from exc


def _save_new_key(path: Path, key: Ed25519PrivateKey) -> None:
    """Create a key file without overwriting one another run may have created."""
    path.parent.mkdir(parents=True, exist_ok=True)
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(seed).decode("ascii") + "\n")
    print(f"WARNING: created a development key at {path}. It is for tests only; never use it on a real PC.")


def _can_replace_keys(path: Path, public_key: str) -> bool:
    """Require explicit permission to replace pins that belong to another key."""
    if not path.exists() and not path.is_symlink():
        return True
    try:
        pinned = load_pinned_keys(path)
    except PinnedKeysError:
        return False
    return all(dump_public_key(key) == public_key for key in pinned.values())


def _build_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the policy body exactly as docs/en/02_ARCHITECTURE.md section 6.2 shows it."""
    issued = datetime.now(UTC).replace(microsecond=0) if args.now or args.issued_at is None else args.issued_at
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
    if not _KID_RE.fullmatch(args.kid):
        print("error: --kid must contain 1–64 letters, digits, dots, underscores or hyphens", file=sys.stderr)
        return 2
    try:
        body = _build_body(args)
        parse_policy_body(body)
    except (PolicyParseError, OverflowError) as exc:
        print(f"error: invalid policy ({exc})", file=sys.stderr)
        return 2
    key_path: Path | None = args.key_file
    reuse_key = key_path is not None and key_path.exists()
    key = _load_key(key_path) if key_path is not None and reuse_key else Ed25519PrivateKey.generate()
    public_key = dump_public_key(key.public_key())
    keys_path = args.out / "keys.json"
    if not args.force and not _can_replace_keys(keys_path, public_key):
        print("error: existing keys.json differs or cannot be read; use --force to replace it", file=sys.stderr)
        return 2
    envelope = sign(key, body, args.kid).model_dump(mode="json")
    if args.tamper:
        _tamper(envelope)
    if key_path is not None and not reuse_key:
        _save_new_key(key_path, key)
    args.out.mkdir(parents=True, exist_ok=True)
    policy_path = args.out / "policy.json"
    keys_doc = {"keys": [{"kid": args.kid, "public_key": public_key}]}
    keys_path.write_text(json.dumps(keys_doc, indent=2) + "\n", encoding="utf-8")
    policy_path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {keys_path}")
    print(f"wrote {policy_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
