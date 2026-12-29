"""Dev-only: print a pairing code, so pairing can be demoed before the dashboard exists (T-011).

    OGK_ENV=dev uv run python tools/dev_enroll_code.py --demo              # demo parent + child "An"
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --child <child-id>  # an existing child
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --demo-policy       # next signed policy of the demo child
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --publish --quota 3 3 [--night-lock | --all-open]
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --preset 6-11       # the age preset (T-032)
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --domain chat.example social block
    OGK_ENV=dev uv run python tools/dev_enroll_code.py --app-hash <sha256> block

Every command runs **only** with ``OGK_ENV=dev`` exactly (spec T-050 §2): a server started without
``OGK_ENV`` is closed, and real codes and policies come from the parent's dashboard, not from a
shell on the server.

``--demo-policy`` (T-012) stands in for the parent's policy editor (T-020): it builds the body
with the shared ``PolicyBody``, signs it with the server's policy key (``OGK_POLICY_KEY_FILE`` /
``OGK_POLICY_KID``, the key the agents pinned at pairing) and stores it as the next version, so
the VM demo can show heartbeat → ``GET /policy`` 200 → 304, and again 200 after a second run.

``--publish`` (T-020) is the parent's edit of the quotas and the 7×48 grids, through the real
``PublishPolicy`` use case (version check, validation, signature, audit row) as the demo parent
"Mẹ": ``--quota WEEKDAY WEEKEND`` (minutes) and/or ``--night-lock`` / ``--all-open``. What is not
given stays as the latest policy has it, so run it after ``--demo-policy`` to keep the demo rules.
``--quota 3 3`` is the F1.1 acceptance setting. Same server key settings as ``--demo-policy``.

The code is issued through the real use case (``IssueEnrollCode``) on behalf of the child's
parent, with the current ``CONSENT_VERSION``, so pairing records that parent's consent exactly as
the dashboard will (T-050 ``/enroll-codes``).

The demo parent (``demo-parent@ogk.example``) can log in: its ``email_hash`` uses the server's
lookup key (``OGK_LOOKUP_KEY_FILE``, the same file as the server) and its password comes from
``OGK_DEMO_PASSWORD`` or a prompt; there is no fixed password in the repository. Setting
``OGK_DEMO_PASSWORD`` again replaces the demo parent's password.
Reads ``OGK_DATABASE_URL`` (default ``sqlite+aiosqlite:///./ogk.db``); run ``alembic upgrade head``
first. Demo data uses the reserved ``.example`` domain (forbidden list 5); ``*_enc`` fields are
encrypted with the server's data key (``OGK_DATA_KEY_FILE``, the same file as the server, T-051),
so the server can decrypt them.

Owner: SV-Server · Task: T-011, T-012, T-020, T-050, T-051
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import hmac
import os
import re
import sys
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from ogk_core.crypto.signing import sign
from ogk_core.domain.schedule import MINUTES_PER_DAY, Schedule
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application.catalog import CATEGORIES, VERDICTS
from ogk_server.application.emails import normalise_email
from ogk_server.application.enroll import CONSENT_VERSION, ENROLL_CODE_TTL, IssueEnrollCode
from ogk_server.application.policy_changes import PolicyChange, RuleLimitReached, RuleRejected
from ogk_server.application.policy_edit import PolicyEdit
from ogk_server.application.ports import Actor, EncryptedColumn
from ogk_server.application.presets import PRESETS, PresetCatalog
from ogk_server.application.publish_policy import PolicyConflict, PublishPolicy, PublishResult
from ogk_server.application.rule_changes import ApplyPreset, SetAppRule, SetDomainRule
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.auth.passwords import PasswordService
from ogk_server.infra.catalog_loader import load_catalog, load_nt6
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import Child, Parent, Policy
from ogk_server.infra.nudger import NoPolicyNudge
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import (
    DATA_DIR,
    DATA_KEY_LEN,
    LOOKUP_KEY_LEN,
    KeyFileError,
    Settings,
    SigningKey,
    load_raw_key,
    load_signing_key,
)
from ogk_server.web.rules_page import GetRulesPage
from ogk_server.web.schedule_settings import GetScheduleSettings
from pydantic import ValidationError
from sqlalchemy import func, make_url, select

DEFAULT_DATABASE_URL = "sqlite+aiosqlite:///./ogk.db"  # same default as ogk_server.settings.Settings
DEMO_EMAIL = "demo-parent@ogk.example"
DEMO_BIRTH_YEAR = 2016  # the 9-year-old persona "An" (01 §3)
DEMO_PARENT_DISPLAY = "Mẹ"  # shown to the child as "set by" (NT4)
DEMO_POLICY_LIFETIME = timedelta(days=7)


class DemoSetupError(Exception):
    """The demo parent cannot be set up (no lookup or data key, no password); the message says why."""


async def _demo_family(
    db: Database, cipher: AesGcmFieldCipher, email_hash: str, pw_hash: str | None
) -> tuple[uuid.UUID, uuid.UUID]:
    """(parent_id, child_id) of the demo family, created on first use and reused afterwards.

    ``pw_hash`` replaces the demo parent's password when given; a new demo parent needs one. Ids
    are chosen before the insert: each encrypted value is bound to its row (spec T-051 D1).
    """
    async with db.sessions() as session, session.begin():
        parent = await session.scalar(select(Parent).where(Parent.email_hash == email_hash))
        if parent is None:
            if pw_hash is None:
                raise DemoSetupError("a new demo parent needs a password")
            pid = uuid.uuid4()
            parent = Parent(
                id=pid,
                email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, normalise_email(DEMO_EMAIL)),
                email_hash=email_hash,
                pw_hash=pw_hash,
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, DEMO_PARENT_DISPLAY),
            )
            session.add(parent)
            await session.flush()
        elif pw_hash is not None:
            parent.pw_hash = pw_hash
        child = await session.scalar(select(Child).where(Child.parent_id == parent.id).limit(1))
        if child is None:
            child = _demo_child(cipher, parent.id)
            session.add(child)
            await session.flush()
        return parent.id, child.id


def _demo_child(cipher: AesGcmFieldCipher, parent_id: uuid.UUID) -> Child:
    cid = uuid.uuid4()
    name_enc = cipher.encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, cid, "An")
    year_enc = cipher.encrypt(EncryptedColumn.CHILD_BIRTH_YEAR, cid, str(DEMO_BIRTH_YEAR))
    return Child(id=cid, parent_id=parent_id, display_name_enc=name_enc, birth_year_enc=year_enc)


def _demo_keys() -> tuple[str, AesGcmFieldCipher]:
    """The server's lookup and data keys: the demo parent's ``email_hash`` and the field cipher.

    Same files as the server, so the demo parent can log in and the server decrypts the demo
    family's ``*_enc`` fields; the two keys must differ, as the server checks (spec T-051).
    """
    lookup = _server_key("OGK_LOOKUP_KEY_FILE", "lookup", LOOKUP_KEY_LEN)
    data = _server_key("OGK_DATA_KEY_FILE", "data", DATA_KEY_LEN)
    if hmac.compare_digest(lookup, data):
        raise DemoSetupError("OGK_DATA_KEY_FILE holds the lookup key: use the server's data key")
    return EmailHasher(lookup).hash(DEMO_EMAIL), AesGcmFieldCipher(data)


def _server_key(variable: str, name: str, length: int) -> bytes:
    path = os.environ.get(variable)
    if not path:
        raise DemoSetupError(f"set {variable} to the server's {name} key file")
    try:
        return load_raw_key(Path(path), length)
    except KeyFileError as error:
        raise DemoSetupError(str(error)) from None


async def _demo_pw_hash(new_parent: bool) -> str | None:
    """Argon2id hash of ``OGK_DEMO_PASSWORD``, or of a typed password for a new demo parent."""
    password = os.environ.get("OGK_DEMO_PASSWORD")
    if password is None and new_parent:
        password = getpass.getpass("Password for the demo parent (demo-parent@ogk.example): ")
    if password is None:
        return None
    if not password:
        raise DemoSetupError("the demo password must not be empty")
    return await PasswordService().hash(password)


async def _demo_exists(db: Database, email_hash: str) -> bool:
    async with db.sessions() as session:
        return await session.scalar(select(Parent.id).where(Parent.email_hash == email_hash)) is not None


async def _ensure_demo_family(db: Database) -> tuple[uuid.UUID, uuid.UUID]:
    """The demo family, with a parent who can log in (``--demo``, ``--demo-policy``, ``--publish``)."""
    email_hash, cipher = _demo_keys()  # both keys are checked before anything is written
    pw_hash = await _demo_pw_hash(new_parent=not await _demo_exists(db, email_hash))
    return await _demo_family(db, cipher, email_hash, pw_hash)


async def _parent_of(db: Database, child_id: uuid.UUID) -> uuid.UUID | None:
    async with db.sessions() as session:
        return await session.scalar(select(Child.parent_id).where(Child.id == child_id))


async def issue(database_url: str, child_id: uuid.UUID | None) -> tuple[str, uuid.UUID]:
    """A fresh code for ``child_id`` (or the demo child); ``LookupError`` if the child does not exist."""
    db = Database(database_url)
    try:
        if child_id is None:
            parent_id, child_id = await _ensure_demo_family(db)
        else:
            found = await _parent_of(db, child_id)
            if found is None:
                raise LookupError(child_id)
            parent_id = found
        clock = SystemClock()
        use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
        issued = await use_case(Actor.parent(parent_id), child_id, CONSENT_VERSION, None, child_consent=True)
        return issued.code, child_id
    finally:
        await db.dispose()


def _rfc3339(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def demo_policy_body(child_id: uuid.UUID, version: int, issued_at: datetime) -> dict[str, Any]:
    """A small but complete policy: 1 h 30 on weekdays, no screen 22:00-06:00, games 45 min.

    Domains are reserved ``.example`` names only (forbidden list 5).
    """
    night = Schedule.night_lock().to_b64()
    body = {
        "policy_id": str(uuid.uuid4()),
        "child_id": str(child_id),
        "version": version,
        "issued_at": _rfc3339(issued_at),
        "expires_at": _rfc3339(issued_at + DEMO_POLICY_LIFETIME),
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": 90, "weekend": 150},
        "schedule": {"weekday": night, "weekend": night},
        "budgets": [{"category": "games", "minutes": 45}],
        "apps": [],
        "domains": [
            {"suffix": "games.example", "category": "games", "verdict": "limit"},
            {"suffix": "adult.example", "category": "adult", "verdict": "block"},
        ],
        "category_verdicts": {"uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": DEMO_PARENT_DISPLAY, "at": _rfc3339(issued_at)},
    }
    return PolicyBody.model_validate(body).model_dump(mode="json")


async def publish_demo_policy(database_url: str, key: SigningKey) -> tuple[int, uuid.UUID]:
    """Sign and store the demo child's next policy version; (version, child_id)."""
    db = Database(database_url)
    try:
        parent_id, child_id = await _ensure_demo_family(db)
        issued_at = SystemClock().wall().replace(microsecond=0)
        async with db.sessions() as session, session.begin():
            latest = await session.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id))
            version = (latest or 0) + 1
            envelope = sign(key.private, demo_policy_body(child_id, version, issued_at), key.kid)
            session.add(
                Policy(
                    child_id=child_id,
                    version=version,
                    body=envelope.body,
                    signature=base64.b64decode(envelope.sig),
                    kid=key.kid,
                    issued_at=issued_at,
                    expires_at=issued_at + DEMO_POLICY_LIFETIME,
                    created_by=parent_id,
                )
            )
        return version, child_id
    finally:
        await db.dispose()


async def publish_edit(
    database_url: str, key: SigningKey, quota: tuple[int, int] | None, grid: Schedule | None
) -> tuple[PublishResult, uuid.UUID]:
    """Publish the demo child's quotas and/or grids as the demo parent, through ``PublishPolicy``.

    Reads the latest settings first (``GetScheduleSettings``, like the dashboard form), applies what
    was asked and posts it back with that version as ``base_version``; ``PolicyConflict`` if another
    publish got in between.
    """
    db = Database(database_url)
    try:
        parent_id, child_id = await _ensure_demo_family(db)
        actor = Actor.parent(parent_id, display=DEMO_PARENT_DISPLAY)
        clock = SystemClock()
        current = await GetScheduleSettings(SqlUnitOfWork(db.read_sessions, clock, read_only=True))(actor, child_id)
        edit = PolicyEdit(
            quota_weekday=current.quota_weekday_min if quota is None else quota[0],
            quota_weekend=current.quota_weekend_min if quota is None else quota[1],
            schedule_weekday=Schedule.from_b64(current.weekday_b64) if grid is None else grid,
            schedule_weekend=Schedule.from_b64(current.weekend_b64) if grid is None else grid,
        )
        publish = PublishPolicy(SqlUnitOfWork(db.sessions, clock), Ed25519PolicySigner(key), NoPolicyNudge(), clock)
        return await publish(actor, child_id, edit, current.policy_version, None), child_id
    finally:
        await db.dispose()


async def publish_change(
    database_url: str, key: SigningKey, make_change: Callable[[PresetCatalog], PolicyChange], *, versioned: bool
) -> tuple[PublishResult, uuid.UUID]:
    """Publish one rule change as the demo parent, through the real ``PublishPolicy`` (T-032).

    ``versioned`` posts the version just read as ``base_version`` (the preset, like its route); a
    single-rule edit passes ``None`` and applies on the latest version, like its route.
    """
    source = PresetCatalog(load_catalog(DATA_DIR / "categories.csv"), load_nt6(DATA_DIR / "nt6_allowlist.json"))
    db = Database(database_url)
    try:
        parent_id, child_id = await _ensure_demo_family(db)
        actor = Actor.parent(parent_id, display=DEMO_PARENT_DISPLAY)
        clock = SystemClock()
        base_version = None
        if versioned:
            page = await GetRulesPage(SqlUnitOfWork(db.read_sessions, clock, read_only=True))(actor, child_id)
            base_version = page.policy_version
        publish = PublishPolicy(SqlUnitOfWork(db.sessions, clock), Ed25519PolicySigner(key), NoPolicyNudge(), clock)
        return await publish(actor, child_id, make_change(source), base_version, None), child_id
    finally:
        await db.dispose()


def _server_policy_key() -> SigningKey | None:
    """The policy key from the server's own ``OGK_*`` settings; None (and a message) if unusable."""
    try:
        settings = Settings()
        return SigningKey(settings.policy_kid, load_signing_key(settings.policy_key_file))
    except (ValidationError, KeyFileError) as exc:
        reason = "missing or invalid settings" if isinstance(exc, ValidationError) else str(exc)
        print(
            f"refused: {reason}. Set the server's OGK_POLICY_KEY_FILE, OGK_POLICY_KID (and the token key settings) "
            "as for the server: agents verify policies with the key they pinned at pairing",
            file=sys.stderr,
        )
        return None


def describe_database(url: str) -> str:
    """Where the code goes, for the operator: the absolute SQLite file, or the URL without password.

    The usual "404 enroll_code_not_found" in a demo is the CLI and the server using different files.
    """
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        return str(Path(parsed.database).resolve()) if parsed.database else ":memory:"
    return parsed.render_as_string(hide_password=True)


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dev only: print a one-time pairing code (10 minutes).")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true", help="use (or create) the demo parent and child")
    target.add_argument("--child", type=uuid.UUID, help="id of an existing child")
    target.add_argument("--demo-policy", action="store_true", help="sign and store the demo child's next policy")
    target.add_argument("--publish", action="store_true", help="publish the demo child's quotas/grids (PublishPolicy)")
    target.add_argument("--preset", choices=sorted(PRESETS), help="apply an age preset to the demo child's policy")
    target.add_argument(
        "--domain",
        nargs=3,
        metavar=("SUFFIX", "CATEGORY", "VERDICT"),
        help="set the demo child's rule for a domain (NT6 domains are refused)",
    )
    target.add_argument(
        "--app-hash", nargs=2, metavar=("SHA256", "VERDICT"), help="set a rule for an executable by its SHA-256"
    )
    parser.add_argument(
        "--quota", nargs=2, type=_minutes, metavar=("WEEKDAY", "WEEKEND"), help="daily minutes, with --publish"
    )
    grid = parser.add_mutually_exclusive_group()
    grid.add_argument("--night-lock", action="store_true", help="with --publish: closed 22:00-06:00, every day")
    grid.add_argument("--all-open", action="store_true", help="with --publish: open all day, every day")
    args = parser.parse_args(argv)
    edits = args.quota is not None or args.night_lock or args.all_open
    if edits and not args.publish:
        parser.error("--quota, --night-lock and --all-open need --publish")
    if args.publish and not edits:
        parser.error("--publish needs --quota and/or --night-lock / --all-open")
    _check_rule_arguments(parser, args)
    return args


def _check_rule_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Refuse a bad ``--domain`` / ``--app-hash`` before anything runs (the use case validates again)."""
    if args.domain is not None:
        suffix, category, verdict = args.domain
        if category not in CATEGORIES or verdict not in VERDICTS or "." not in suffix.strip("."):
            parser.error(
                "--domain needs SUFFIX (two labels or more), a CATEGORY of the six and ALLOW/BLOCK/LIMIT in lower case"
            )
    if args.app_hash is not None:
        digest, verdict = args.app_hash
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or verdict not in VERDICTS:
            parser.error("--app-hash needs 64 lower-case hex digits and a VERDICT (allow, block, limit)")


def _minutes(text: str) -> int:
    """argparse type: whole minutes in a day, 0-1440."""
    value = int(text)
    if not 0 <= value <= MINUTES_PER_DAY:
        raise argparse.ArgumentTypeError(f"{text} is not between 0 and {MINUTES_PER_DAY}")
    return value


def _database_url() -> str:
    url = os.environ.get("OGK_DATABASE_URL")
    if url is None:
        print(
            "warning: OGK_DATABASE_URL is not set, using ./ogk.db — the server must use the same file", file=sys.stderr
        )
    return url or DEFAULT_DATABASE_URL


def _demo_policy(database_url: str) -> int:
    key = _server_policy_key()
    if key is None:
        return 2
    version, child_id = asyncio.run(publish_demo_policy(database_url, key))
    print(f"Demo policy v{version} for child {child_id} (kid {key.kid}, valid {DEMO_POLICY_LIFETIME.days} days)")
    print(f"db: {describe_database(database_url)}")
    return 0


def _publish(database_url: str, args: argparse.Namespace) -> int:
    key = _server_policy_key()
    if key is None:
        return 2
    grid = Schedule.night_lock() if args.night_lock else Schedule.all_open() if args.all_open else None
    quota = None if args.quota is None else (args.quota[0], args.quota[1])
    try:
        result, child_id = asyncio.run(publish_edit(database_url, key, quota, grid))
    except PolicyConflict as conflict:
        print(f"conflict: someone published v{conflict.current_version} meanwhile; run it again", file=sys.stderr)
        return 1
    state = "published" if result.changed else "unchanged, nothing published"
    print(f"Policy v{result.version} for child {child_id}: {state} (kid {key.kid})")
    print(f"db: {describe_database(database_url)}")
    return 0


def _rule(database_url: str, args: argparse.Namespace) -> int:
    key = _server_policy_key()
    if key is None:
        return 2
    if args.preset is not None:
        make_change: Callable[[PresetCatalog], PolicyChange] = lambda source: ApplyPreset(args.preset, source)  # noqa: E731
    elif args.domain is not None:
        suffix, category, verdict = args.domain
        make_change = lambda source: SetDomainRule(suffix, category, verdict, source.nt6, source.domain_keys)  # noqa: E731
    else:
        digest, verdict = args.app_hash
        make_change = lambda _source: SetAppRule(digest, "dev-app.exe", "uncategorized", verdict)  # noqa: E731
    try:
        result, child_id = asyncio.run(
            publish_change(database_url, key, make_change, versioned=args.preset is not None)
        )
    except PolicyConflict as conflict:
        print(f"conflict: someone published v{conflict.current_version} meanwhile; run it again", file=sys.stderr)
        return 1
    except (RuleRejected, RuleLimitReached) as refused:
        print(f"refused: {refused.code}", file=sys.stderr)
        return 1
    state = "published" if result.changed else "unchanged, nothing published"
    print(f"Policy v{result.version} for child {child_id}: {state} (kid {key.kid})")
    print(f"db: {describe_database(database_url)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)
    if os.environ.get("OGK_ENV") != "dev":
        # Fail closed: the server treats anything but dev as prod, and --demo-policy / --publish sign
        # with the key every agent pins.
        print(
            "refused: runs only with OGK_ENV=dev — real pairing codes and policies come from the parent's dashboard",
            file=sys.stderr,
        )
        return 2
    try:
        return _run(args, _database_url())
    except DemoSetupError as error:
        print(f"cannot set up the demo parent: {error}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace, database_url: str) -> int:
    if args.publish:
        return _publish(database_url, args)
    if args.preset is not None or args.domain is not None or args.app_hash is not None:
        return _rule(database_url, args)
    if args.demo_policy:
        return _demo_policy(database_url)
    try:
        code, child_id = asyncio.run(issue(database_url, args.child))
    except LookupError:
        print(f"no child with id {args.child}", file=sys.stderr)
        return 1
    minutes = int(ENROLL_CODE_TTL.total_seconds() // 60)
    print(f"Pairing code: {code}   (child {child_id}, valid {minutes} minutes, single use)")
    print(f"db: {describe_database(database_url)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
