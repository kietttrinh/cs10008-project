"""Server composition root: settings, keys, database and services, wired once at startup.

Nothing is read at import time (``import ogk_server.main`` needs no environment): the lifespan
loads ``Settings`` and both keys, then puts the services on ``app.state`` for the dependencies
(``get_uow``, ``current_device``, the routes). A missing or unsafe key file stops the startup.
``/healthz`` = the process is alive; ``/readyz`` = keys loaded, the database at the schema
revision this code expects and writable, and every started worker alive (``infra/readiness.py``, 02 §9).

Run: ``uv run uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000`` with the ``OGK_*``
variables set (see ``settings.py``) and the schema migrated by Alembic.

Owner: SV-Server · Task: T-001, T-011, T-012, T-020, T-041, T-046, T-050, T-094, T-085, T-118, T-124, T-125
"""

from __future__ import annotations

import asyncio
import base64
import os
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from ogk_core.domain.clock import Clock
from starlette.datastructures import State
from starlette.types import ASGIApp

from ogk_server.api.problems import install_problem_handlers, problem
from ogk_server.api.v1.account import router as account_router
from ogk_server.api.v1.agent import router as agent_router
from ogk_server.api.v1.auth import login_router as auth_login_router
from ogk_server.api.v1.auth import router as auth_router
from ogk_server.api.v1.change_password import router as change_password_router
from ogk_server.api.v1.export import router as export_router
from ogk_server.api.v1.parent import router as parent_router
from ogk_server.api.v1.password_reset import confirm_router as reset_confirm_router
from ogk_server.api.v1.password_reset import request_router as reset_request_router
from ogk_server.api.v1.rules import router as rules_router
from ogk_server.api.v1.second_factor import code_router as login_code_router
from ogk_server.api.v1.second_factor import router as totp_router
from ogk_server.api.v1.signup import confirm_router as signup_confirm_router
from ogk_server.api.v1.signup import request_router as signup_request_router
from ogk_server.api.v1.ws import router as ws_router
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.expire_requests import ExpireRequests
from ogk_server.application.login import new_unknown_account_throttle
from ogk_server.application.mail_jobs import MailJobQueue, MailOutbox, MailQuota
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.mail_rows import SweepMailRows
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.removals import ExpireIdleDevices
from ogk_server.application.renew_policies import RenewPolicies
from ogk_server.application.retention import ApplyRetention
from ogk_server.application.rollup import RollUpUsage
from ogk_server.application.totp_setups import TotpSetups
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.auth.device_tokens import DeviceTokenService
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.auth.form_traps import MailFormTraps
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import ALL_PURPOSES, PreSessionCsrf
from ogk_server.auth.totp import TotpService
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.body_limit import BodySizeLimit
from ogk_server.infra.catalog_loader import load_catalog, load_nt6
from ogk_server.infra.clock import SystemClock
from ogk_server.infra.db import Database
from ogk_server.infra.event_quota import DailyEventQuota
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.logging_setup import configure_logging
from ogk_server.infra.mail import is_gmail, smtp_sender
from ogk_server.infra.nudger import HubPolicyNudger
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.infra.readiness import ReadinessProbe
from ogk_server.infra.security_headers import SecurityHeaders
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.infra.ws_hub import CLOSE_GOING_AWAY, InMemoryCommandHub
from ogk_server.settings import DEFAULT_MAX_BODY_BYTES, Settings, load_server_keys
from ogk_server.web.documentation_page import router as documentation_router
from ogk_server.web.error_pages import install_error_pages
from ogk_server.web.pages import router as dashboard_pages
from ogk_server.web.routes import demo as web_demo
from ogk_server.web.routes import pages as web_pages
from ogk_server.web.routes import router as web_router
from ogk_server.web.security_page import router as security_router
from ogk_server.workers.idle_devices import IdleDeviceWorker
from ogk_server.workers.mail_rows import MailRowSweeper
from ogk_server.workers.policy_renewal import PolicyRenewalWorker
from ogk_server.workers.request_expiry import RequestExpiryWorker
from ogk_server.workers.retention import RetentionWorker
from ogk_server.workers.rollup import RollupWorker
from ogk_server.workers.socket_sweeper import SocketSweeper

ENROLL_PER_MINUTE = 5  # 04 §5.2
BIND_PER_MINUTE = 5  # per device: pairing codes tried on a paired PC (spec T-110 D1)
REFRESH_PER_MINUTE = 60  # spec T-011 §8: room for ~40 PCs behind one NAT refreshing at once
HEARTBEAT_PER_MINUTE = 12  # spec T-012 §8 Q4: the agent retries every 10 s while its WebSocket is down
HEARTBEAT_BURST = 6
POLICY_PER_MINUTE = 6  # review T-012 sec #1: a download follows a heartbeat that said "newer"
POLICY_BURST = 3
NOTICES_PER_MINUTE = 6  # per device (T-108): the agent asks after a start and when the tab is opened
NOTICES_BURST = 3
COMMAND_BURST = 5  # per device: 5 at once, then one every 30 s (spec T-044 D7)
COMMAND_REFILL_SEC = 30
ACK_PER_MINUTE = 30  # per device (spec T-044 D7)
ACK_BURST = 10
REQUEST_PER_MINUTE = 6  # per device: a child request (spec T-048 §2.1); the agent itself spaces reports 30 s
REQUEST_BURST = 6
WS_CONNECT_PER_MINUTE = 6  # per device (spec T-044 D7): a reconnect storm after a server restart
WS_CONNECT_BURST = 3
EVENTS_PER_MINUTE = 10  # 04 §5, spec T-040 Q3: a long outbox (100 batches) drains in about 10 minutes
EVENTS_BURST = 10
LOGIN_PER_MINUTE = 10  # 04 §5.2, /auth/login only
PARENT_IP_PER_MINUTE = 300  # parent API before authentication (spec T-050 Q6)
SESSION_PER_MINUTE = 60  # parent API per session after authentication
CHANGE_PASSWORD_PER_HOUR = 10  # per account, whatever the session: each change can cost a mail (T-114)
EXPORT_PER_HOUR = 5  # per account (T-125)
DELETE_ACCOUNT_PER_HOUR = 5  # per account, whatever the session (T-125)
SIGNUP_CONFIRM_PER_MINUTE = 10
RESET_REQUEST_PER_MINUTE = 5  # spec T-085 §2.2
RESET_CONFIRM_PER_MINUTE = 10  # the /auth/* figure of 04 §5.2 (spec T-085 §3.8)

log = structlog.get_logger(__name__)

Lifespan = Callable[[FastAPI], AbstractAsyncContextManager[None]]


class _Server(FastAPI):
    """``add_middleware`` runs inside Starlette's 500 handler; the security headers must be outside it (T-124)."""

    def build_middleware_stack(self) -> ASGIApp:
        return SecurityHeaders(
            super().build_middleware_stack(),
            https=lambda: str(getattr(self.state, "public_origin", "")).startswith("https://"),
        )


def create_app(settings: Settings | None = None, *, clock: Clock | None = None) -> FastAPI:
    """``settings``/``clock`` are for tests; by default ``Settings()`` and the system clock at startup.

    No public map of the API (05 §3.1): ``/openapi.json`` exists only with ``OGK_ENV=dev`` exactly,
    so a server started without ``OGK_ENV`` is closed. ``/docs`` and ``/redoc`` are never served:
    FastAPI's pages load Swagger UI / ReDoc from a public CDN (forbidden list #3).
    """
    dev = os.environ.get("OGK_ENV") == "dev"
    app = _Server(
        title="OGK server",
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json" if dev else None,
        lifespan=_lifespan(settings, clock),
    )
    install_problem_handlers(app)
    install_error_pages(app)  # a browser gets a page instead of problem+json (T-118)
    app.add_middleware(
        BodySizeLimit,
        max_bytes=lambda: getattr(app.state, "max_body_bytes", DEFAULT_MAX_BODY_BYTES),
        too_large=problem(413, "payload_too_large"),
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", response_model=None)
    async def readyz(request: Request) -> dict[str, str] | JSONResponse:
        return await _readiness(request)

    app.include_router(agent_router, prefix="/api/v1")
    app.include_router(parent_router, prefix="/api/v1")
    app.include_router(export_router, prefix="/api/v1")
    app.include_router(ws_router, prefix="/api/v1")
    app.include_router(rules_router, prefix="/api/v1")
    app.include_router(auth_login_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(login_code_router, prefix="/api/v1")
    app.include_router(totp_router, prefix="/api/v1")
    app.include_router(change_password_router, prefix="/api/v1")
    app.include_router(account_router, prefix="/api/v1")
    app.include_router(signup_request_router, prefix="/api/v1")
    app.include_router(signup_confirm_router, prefix="/api/v1")
    app.include_router(reset_request_router, prefix="/api/v1")
    app.include_router(reset_confirm_router, prefix="/api/v1")
    app.include_router(web_router)
    app.state.demo_pages = dev
    if dev:
        app.include_router(web_demo)  # fixture pages that save nothing: never next to real accounts (T-104)
    app.include_router(web_pages)
    app.include_router(documentation_router)
    app.include_router(security_router)
    app.include_router(dashboard_pages)
    return app


def _lifespan(settings: Settings | None, clock: Clock | None) -> Lifespan:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        current = settings if settings is not None else Settings()
        previous = structlog.get_config()
        configure_logging(current.log_level)  # JSON, allowlisted keys, INFO by default
        workers: dict[str, asyncio.Task[None]] = {}
        try:
            _wire(app, current, clock if clock is not None else SystemClock())
            started = {
                "policy_renewal": _start_renewal(app, current),
                "rollup": _start_rollup(app, current),
                "request_expiry": _start_request_expiry(app, current),
                "idle_devices": _start_idle_sweep(app, current),
                "retention": _start_retention(app, current),
                "socket_sweeper": _start_sweeper(app),
                "mail_jobs": asyncio.create_task(app.state.mail_jobs.run()),  # one worker: jobs run one at a time
                "mail_rows": _start_mail_row_sweep(app),
            }
            workers = {name: task for name, task in started.items() if task is not None}  # None: switched off
            app.state.workers = workers
            app.state.readiness = ReadinessProbe(app.state.db, app.state.clock, workers)
            yield
        finally:
            for worker in workers.values():
                worker.cancel()
            await asyncio.gather(*workers.values(), return_exceptions=True)
            if getattr(app.state, "mail_outbox", None) is not None:
                await app.state.mail_outbox.close()
            await _stop_sockets(app)
            if getattr(app.state, "db", None) is not None:
                await app.state.db.dispose()
            structlog.configure(**previous)  # the process-wide config is the app's only while it runs

    return lifespan


async def _stop_sockets(app: FastAPI) -> None:
    """Graceful shutdown: drop the nudges still waiting and close every agent socket with ``1001``."""
    nudger = getattr(app.state, "policy_nudger", None)
    if isinstance(nudger, HubPolicyNudger):
        await nudger.aclose()
    hub = getattr(app.state, "command_hub", None)
    if hub is not None:
        hub.close_all(CLOSE_GOING_AWAY)
        await asyncio.sleep(0)  # let the sender tasks start their close


def _wire(app: FastAPI, settings: Settings, clock: Clock) -> None:
    """Build every service once; the dependencies read them from ``app.state``."""
    keys = load_server_keys(settings)  # refuses unsafe/identical keys: the server does not start
    state = app.state
    state.clock = clock
    state.db = Database(settings.database_url)
    state.tokens = DeviceTokenService(keys.token, clock)
    state.bindings = SqlProfileBindings(state.db.read_sessions)  # device_profile (T-094)
    state.device_cache = DeviceStatusCache(clock)  # current_device reads it; get_uow evicts revokes into it
    state.email_hasher = EmailHasher(keys.lookup)
    state.field_cipher = AesGcmFieldCipher(keys.data)  # the *_enc columns (04 §4.1, T-051)
    state.passwords = PasswordService()  # Argon2id in worker threads behind one shared limiter
    state.totp = TotpService()
    state.totp_setups = TotpSetups(clock)  # unconfirmed secrets: RAM only, 10 minutes (T-099)
    state.unknown_accounts = new_unknown_account_throttle(clock)  # emails without an account lock too
    state.presession = PreSessionCsrf(clock, ALL_PURPOSES)  # anonymous forms' CSRF; key in RAM only
    state.public_origin = settings.public_origin  # CSRF Origin check; never the request's Host (02 §9)
    # What agents pin to verify policies and commands: the *policy* key, never the token key.
    state.server_pubkey = base64.b64encode(keys.policy.private.public_key().public_bytes_raw()).decode()
    state.policy_kid = keys.policy.kid
    state.policy_signer = Ed25519PolicySigner(keys.policy)  # the policy key only, never the token key
    state.preset_catalog = PresetCatalog(load_catalog(settings.categories_file), load_nt6(settings.nt6_file))
    state.command_signer = CommandSigner(state.policy_signer, state.field_cipher)  # same key and kid as policies
    state.command_hub = InMemoryCommandHub()  # one process: the agents' WebSockets (--workers 1, 02 §2)
    state.command_pusher = state.command_hub
    state.policy_nudger = HubPolicyNudger(state.command_hub, state.command_signer, clock)
    state.trusted_proxies = settings.trusted_proxies
    state.max_body_bytes = settings.max_body_bytes
    _wire_limiters(state, clock)
    _wire_mail(state, settings, clock)


def _wire_mail(state: State, settings: Settings, clock: Clock) -> None:
    """Signup and password reset by email (spec T-085): sender, queue, quotas, traps, buckets."""
    state.mail_enabled = settings.mail_enabled
    state.registration_open = settings.registration_open
    if settings.registration == "open" and not settings.mail_enabled:
        log.warning("registration_closed_no_smtp")  # the email cannot be proven without mail (§3.4)
    state.mailer = smtp_sender(settings, clock)
    state.mail_outbox = None if state.mailer is None else MailOutbox(state.mailer)  # jobs never wait for SMTP
    # notices outside the signup and reset flows: never through Gmail (T-114 D1)
    state.notice_outbox = None if is_gmail(settings.smtp_host) else state.mail_outbox
    state.mail_texts = MailTexts(settings.mail_timezone, settings.operator_contact or "")
    state.mail_jobs = MailJobQueue()
    state.signup_quota = MailQuota("signup", settings.mail_quota_signup_day)
    state.reset_quota = MailQuota("reset", settings.mail_quota_reset_day)
    state.form_traps = MailFormTraps(clock)
    state.signup_request_limiter = TokenBucketLimiter(  # a burst of N, then one every 3600/N s
        capacity=settings.signup_per_ip_hour, period_sec=3600, clock=clock
    )
    state.signup_confirm_limiter = TokenBucketLimiter(capacity=SIGNUP_CONFIRM_PER_MINUTE, period_sec=60, clock=clock)
    state.reset_request_limiter = TokenBucketLimiter(capacity=RESET_REQUEST_PER_MINUTE, period_sec=60, clock=clock)
    state.reset_confirm_limiter = TokenBucketLimiter(capacity=RESET_CONFIRM_PER_MINUTE, period_sec=60, clock=clock)


def _wire_limiters(state: State, clock: Clock) -> None:
    """The in-RAM token buckets: per device for agents, per IP / session / email for the dashboard."""
    state.enroll_limiter = TokenBucketLimiter(capacity=ENROLL_PER_MINUTE, period_sec=60, clock=clock)
    state.bind_limiter = TokenBucketLimiter(capacity=BIND_PER_MINUTE, period_sec=60, clock=clock)
    state.refresh_limiter = TokenBucketLimiter(capacity=REFRESH_PER_MINUTE, period_sec=60, clock=clock)
    state.heartbeat_limiter = TokenBucketLimiter(  # per device: 6 at once, then one every 5 s
        capacity=HEARTBEAT_BURST, period_sec=60 * HEARTBEAT_BURST / HEARTBEAT_PER_MINUTE, clock=clock
    )
    state.policy_limiter = TokenBucketLimiter(  # per device: 3 at once, then one every 10 s
        capacity=POLICY_BURST, period_sec=60 * POLICY_BURST / POLICY_PER_MINUTE, clock=clock
    )
    state.notices_limiter = TokenBucketLimiter(  # per device: 3 at once, then one every 10 s
        capacity=NOTICES_BURST, period_sec=60 * NOTICES_BURST / NOTICES_PER_MINUTE, clock=clock
    )
    state.ack_limiter = TokenBucketLimiter(  # per device: 10 at once, then one every 2 s
        capacity=ACK_BURST, period_sec=60 * ACK_BURST / ACK_PER_MINUTE, clock=clock
    )
    state.request_limiter = TokenBucketLimiter(  # per device: 6 at once, then one every 10 s
        capacity=REQUEST_BURST, period_sec=60 * REQUEST_BURST / REQUEST_PER_MINUTE, clock=clock
    )
    state.ws_connect_limiter = TokenBucketLimiter(  # per device: 3 at once, then one every 10 s
        capacity=WS_CONNECT_BURST, period_sec=60 * WS_CONNECT_BURST / WS_CONNECT_PER_MINUTE, clock=clock
    )
    state.command_limiter = TokenBucketLimiter(  # per device: the agent keeps 512 used command ids (D7)
        capacity=COMMAND_BURST, period_sec=COMMAND_BURST * COMMAND_REFILL_SEC, clock=clock
    )
    state.event_quota = DailyEventQuota()  # 60 000 accepted events per device per UTC day (T-040 sec M1)
    state.events_limiter = TokenBucketLimiter(  # per device: 10 at once, then one every 6 s
        capacity=EVENTS_BURST, period_sec=60 * EVENTS_BURST / EVENTS_PER_MINUTE, clock=clock
    )
    state.login_limiter = TokenBucketLimiter(capacity=LOGIN_PER_MINUTE, period_sec=60, clock=clock)
    state.parent_ip_limiter = TokenBucketLimiter(capacity=PARENT_IP_PER_MINUTE, period_sec=60, clock=clock)
    state.session_limiter = TokenBucketLimiter(capacity=SESSION_PER_MINUTE, period_sec=60, clock=clock)
    state.export_limiter = TokenBucketLimiter(capacity=EXPORT_PER_HOUR, period_sec=3600, clock=clock)
    state.running_exports = set()  # accounts with a download running (api.limits.export_slot)
    state.delete_account_limiter = TokenBucketLimiter(capacity=DELETE_ACCOUNT_PER_HOUR, period_sec=3600, clock=clock)
    state.change_password_limiter = TokenBucketLimiter(capacity=CHANGE_PASSWORD_PER_HOUR, period_sec=3600, clock=clock)


def _start_renewal(app: FastAPI, settings: Settings) -> asyncio.Task[None] | None:
    """The hourly policy renewal (F4.7); ``OGK_POLICY_RENEWAL_SEC=0`` turns it off."""
    if settings.policy_renewal_sec == 0:
        return None
    state = app.state
    renew = RenewPolicies(
        SqlUnitOfWork(state.db.sessions, state.clock), state.policy_signer, state.policy_nudger, state.clock
    )
    return asyncio.create_task(PolicyRenewalWorker(renew, settings.policy_renewal_sec).run())


def _start_rollup(app: FastAPI, settings: Settings) -> asyncio.Task[None] | None:
    """The daily rollup for the parent report (F3.2); ``OGK_ROLLUP_SEC=0`` turns it off."""
    if settings.rollup_sec == 0:
        return None
    state = app.state
    reads = SqlUnitOfWork(state.db.read_sessions, state.clock, read_only=True)  # reads never queue for the write lock
    roll_up = RollUpUsage(SqlUnitOfWork(state.db.sessions, state.clock), state.clock, reads)
    return asyncio.create_task(RollupWorker(roll_up, settings.rollup_sec).run())


def _start_request_expiry(app: FastAPI, settings: Settings) -> asyncio.Task[None] | None:
    """Expires unanswered child requests (NT3, spec T-048 D3); ``OGK_REQUEST_SWEEP_SEC=0`` turns it off."""
    if settings.request_sweep_sec == 0:
        return None
    state = app.state
    expire = ExpireRequests(
        SqlUnitOfWork(state.db.sessions, state.clock),
        state.command_signer,
        state.command_pusher,
        state.field_cipher,
        state.clock,
    )
    return asyncio.create_task(RequestExpiryWorker(expire, settings.request_sweep_sec).run())


def _start_idle_sweep(app: FastAPI, settings: Settings) -> asyncio.Task[None] | None:
    """Revokes idle PCs silent for 30 days (T-094 D4); ``OGK_IDLE_SWEEP_SEC=0`` turns it off."""
    if settings.idle_sweep_sec == 0:
        return None
    state = app.state
    uow = SqlUnitOfWork(state.db.sessions, state.clock, device_cache=state.device_cache, command_hub=state.command_hub)
    return asyncio.create_task(IdleDeviceWorker(ExpireIdleDevices(uow, state.clock), settings.idle_sweep_sec).run())


def _start_mail_row_sweep(app: FastAPI) -> asyncio.Task[None]:
    """Deletes signup and reset rows older than 24 hours, once an hour (T-085 D5)."""
    state = app.state
    sweep = SweepMailRows(SqlUnitOfWork(state.db.sessions, state.clock), state.clock)
    return asyncio.create_task(MailRowSweeper(sweep).run())


def _start_retention(app: FastAPI, settings: Settings) -> asyncio.Task[None] | None:
    """Applies the retention periods of PRIVACY.md (T-046); ``OGK_RETENTION_SEC=0`` turns it off.

    Its unit of work evicts revoked devices and closes their sockets on commit, like the idle sweep.
    """
    if settings.retention_sec == 0:
        return None
    state = app.state
    uow = SqlUnitOfWork(state.db.sessions, state.clock, device_cache=state.device_cache, command_hub=state.command_hub)
    return asyncio.create_task(RetentionWorker(ApplyRetention(uow, state.clock), settings.retention_sec).run())


def _start_sweeper(app: FastAPI) -> asyncio.Task[None]:
    """Closes the sockets of revoked devices (T-044 D2); reads never queue for the write lock."""
    state = app.state
    return asyncio.create_task(
        SocketSweeper(
            state.command_hub, lambda: SqlUnitOfWork(state.db.read_sessions, state.clock, read_only=True)
        ).run()
    )


async def _readiness(request: Request) -> dict[str, str] | JSONResponse:
    probe: ReadinessProbe | None = getattr(request.app.state, "readiness", None)  # None before the startup
    if probe is None or not await probe.ready():
        return problem(503, "not_ready")
    return {"status": "ready"}


app = create_app()
