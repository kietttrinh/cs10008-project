"""Pairing contracts at the setup boundary.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from devkit.make_dev_ca import generate_dev_ca
from fastapi import FastAPI
from ogk_agent.modules.policy_engine import PolicyEngine
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.platform.setup_ports import SID_SYSTEM, PathSecurity, ServiceInfo, SetupHostError
from ogk_agent.service import agent, connected_wiring
from ogk_agent.service.bus_messages import PolicyActivated
from ogk_agent.service.config import AgentConfig, load_config
from ogk_agent.service.status import StatusWriter
from ogk_agent.service.sync_tls import make_tls_context
from ogk_agent.setup import bundle, cli, enroll, pair
from ogk_agent.setup.cli import run_setup_cli
from ogk_agent.setup.connection import validate_connection_folder
from ogk_agent.setup.result import StepResult
from ogk_agent.setup.texts import bilingual_message
from ogk_agent.store import deprovision
from ogk_agent.store.child_paths import ChildPaths
from ogk_agent.store.deprovision import DeprovisionStore
from ogk_agent.store.pinned_keys import load_pinned_keys
from ogk_agent.store.profiles import ProfileStore
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import EnrollRequest, EnrollResponse
from ogk_server.application.enroll import CONSENT_VERSION
from ogk_server.application.ports import Actor, EncryptedColumn
from ogk_server.auth.sessions import SESSION_COOKIE, new_csrf_secret, new_session_id
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import SCHEMA_REVISION, Database
from ogk_server.infra.models import Base, Child, Parent, ParentSession
from ogk_server.main import create_app
from ogk_server.settings import Settings
from sqlalchemy import text

_CODE = "K7QM-2XPA"
_ACCOUNT = "student-fixture"
_SID = "S-1-5-21-1-2-3-1001"
_KEY = base64.b64encode(bytes(32)).decode()


@pytest.fixture
def connection_dir(tmp_path: Path) -> Path:
    """Give setup the same three connection fields later supplied by the installer."""
    ca = generate_dev_ca(tmp_path / "connection")
    (ca.ca_pem.parent / "config.toml").write_text(
        f'server_url = "https://127.0.0.1"\nca_file = "ca.pem"\nspki_pins = ["{ca.pin}"]\n',
        encoding="utf-8",
    )
    return ca.ca_pem.parent


def _fake_client(monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    """Replace the network while retaining the real request builder and response parser."""
    monkeypatch.setattr(
        enroll,
        "make_client",
        lambda config, version, **kwargs: httpx.AsyncClient(
            base_url=f"{config.server_url}/api/v1/", transport=httpx.MockTransport(handler)
        ),
    )


@pytest.mark.parametrize(
    ("status", "problem", "result"),
    [
        (404, "enroll_code_not_found", "code_not_found"),
        (409, "enroll_code_used", "code_used"),
        (410, "enroll_code_expired", "code_expired"),
        (422, "invalid_request", "code_malformed"),
        (429, "rate_limited", "too_many_tries"),
        (404, None, "server_error"),
        (409, None, "server_error"),
        (500, "internal_error", "server_error"),
        (0, "dial", "unreachable"),
        (0, "certificate", "untrusted"),
        (0, "truncated", "outcome_unknown"),
    ],
)
def test_f4_5_each_refusal_has_its_message(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, status: int, problem: str | None, result: str
) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    original_config = _pair_running(pc, response)
    markers_during_post: list[bool] = []

    def reply(_: httpx.Request) -> httpx.Response:
        markers_during_post.append(bundle.provisioning_pending(pc.data))
        if problem == "dial":
            raise httpx.ConnectTimeout("private")
        if problem == "certificate":
            raise httpx.ConnectError("private") from ssl.SSLCertVerificationError("private")
        if problem == "truncated":
            raise httpx.ReadError("private")
        if problem is None:
            return httpx.Response(status)
        return httpx.Response(
            status,
            json={"code": problem},
            headers={
                "Content-Type": "application/problem+json",
                "Retry-After": "9",
            },
        )

    _fake_client(monkeypatch, reply)
    refused = pc.run(response, enroll_once=enroll.enroll)
    assert refused.result_code == result
    assert markers_during_post == [False]
    params = refused.params
    assert params == ({"seconds": 9} if status == 429 else {})
    assert all(result not in line for line in bilingual_message(f"installer.pair.{result}", **params))
    _assert_running_installation(pc, original_config)


async def test_nt2_pairing_payload_fields(connection_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.url.path == "/api/v1/enroll"
        assert set(json.loads(request.content)) == {"code", "fingerprint_hash", "agent_pubkey"}
        return httpx.Response(201, content=_response().model_dump_json())

    _fake_client(monkeypatch, reply)
    await enroll.enroll(validate_connection_folder(connection_dir), _CODE, "a" * 64, _KEY)


def _response() -> EnrollResponse:
    """Return realistic credentials so setup exercises the real bundle writer."""
    return EnrollResponse(
        device_id=uuid4(),
        child_id=uuid4(),
        access_token="a.b.c",
        access_expires_in=900,
        refresh_token="z" * 43,
        refresh_expires_in=2592000,
        server_pubkey=_KEY,
        kid="fixture",
        server_time=datetime.now(UTC),
    )


class _HealthyHost(FakeSetupHost):
    """Publish one status snapshot so setup can verify the fake service started."""

    def __init__(self, data_dir: Path) -> None:
        super().__init__(accounts={_ACCOUNT: "standard"}, account_sids={_ACCOUNT: _SID})
        self.data_dir = data_dir

    def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        super().start_service(name, timeout_sec=timeout_sec)
        StatusWriter(self.data_dir / "status.json").write(
            {
                "phase": "SUSPENDED_NO_UI",
                "used_sec": 0,
                "remaining_sec": 3600,
                "quota_sec": 3600,
                "flags": [],
                "policy_version": 0,
                "last_policy_error": None,
                "offline_mode": "normal",
                "gate_open": False,
                "budgets_left": {},
            },
            updated_at=datetime.now(UTC),
        )


class _Pairing:
    """Keep retries on one fake PC, with a fresh code file each time."""

    def __init__(self, root: Path, connection: Path) -> None:
        self.data = root / "data"
        self.install = root / "install"
        self.connection = connection
        self.code_file = root / "code.txt"
        self.host = _HealthyHost(self.data)
        self.secrets = FakeSecretStore()
        self.request: EnrollRequest | None = None
        self.account = _ACCOUNT
        self.attempt = 0

    def run(
        self,
        response: EnrollResponse,
        *,
        before_response: Callable[[], None] | None = None,
        enroll_once: enroll.EnrollOnce | None = None,
        restore_dns: Callable[[], None] | None = None,
    ) -> StepResult:
        async def request_enrollment(
            connection: pair.Connection, code: str, fingerprint_hash: str, agent_pubkey: str
        ) -> EnrollResponse:
            self.request = EnrollRequest(code=code, fingerprint_hash=fingerprint_hash, agent_pubkey=agent_pubkey)
            assert not self.code_file.exists()
            assert (self.data / "install_salt").stat().st_size == 32
            if before_response is not None:
                before_response()
            if enroll_once is not None:
                return await enroll_once(connection, code, fingerprint_hash, agent_pubkey)
            return response

        self.attempt += 1
        self.code_file.write_text(f"K7QM-{self.attempt:04d}", encoding="utf-8")
        return pair.run_pair(
            host=self.host,
            child_account=self.account,
            install_dir=self.install,
            data_dir=self.data,
            connection_dir=self.connection,
            code_file=self.code_file,
            secret_store=self.secrets,
            enroll_once=request_enrollment,
            restore_dns=restore_dns,
        )


def _pair_running(pc: _Pairing, response: EnrollResponse) -> bytes:
    """Install a working enrollment and ignore the calls from that initial setup."""
    assert pc.run(response).result_code == "ok"
    assert pc.host.service.state == "RUNNING"
    pc.host.calls.clear()
    return (pc.data / "config.toml").read_bytes()


def _assert_running_installation(pc: _Pairing, original_config: bytes) -> None:
    """Check that the current enrollment is still running and can start again."""
    assert not bundle.provisioning_pending(pc.data)
    assert (pc.data / "config.toml").read_bytes() == original_config
    assert pc.host.service.state == "RUNNING"
    assert all(call[0] != "stop_service" for call in pc.host.calls)


def test_f4_5_pairing_writes_a_complete_enrollment(tmp_path: Path, connection_dir: Path) -> None:
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(reply).result_code == "ok"
    config_path = pc.data / "config.toml"
    assert 'lock_mode = "overlay"' in config_path.read_text(encoding="utf-8").splitlines()
    config = load_config(config_path)
    assert (config.device_id, config.child_id) == (str(reply.device_id), str(reply.child_id))
    assert Path(str(config.ca_file)).read_bytes() == (connection_dir / "ca.pem").read_bytes()
    assert list(load_pinned_keys(pc.data / "keys.json")) == [reply.kid]
    assert pc.secrets.load("refresh_token") == reply.refresh_token.encode()
    assert pc.secrets.load("agent_private_key") is not None
    assert ProfileStore(pc.data / "profiles.json").child_of(_SID) == str(reply.child_id)
    assert pc.host.service.state == "RUNNING"
    assert not bundle.provisioning_pending(pc.data)
    assert pc.host.locked_secrets_dirs == [pc.data / "secrets"]


def test_f4_5_code_never_in_argv_or_logs(
    tmp_path: Path, connection_dir: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    pc = _Pairing(tmp_path, connection_dir)
    pc.code_file.write_text(_CODE, encoding="utf-8")
    account = tmp_path / "account.txt"
    account.write_text(_ACCOUNT, encoding="utf-8")
    argv = ["pair", "--child", str(account), "--connection", str(connection_dir), "--code-file", str(pc.code_file)]
    normalized = _CODE.replace("-", "")
    _fake_client(monkeypatch, lambda _: httpx.Response(409, text=f"{_CODE} {normalized} {_ACCOUNT} {_SID}"))
    assert run_setup_cli(argv, host=pc.host, data_dir=pc.data, install_dir=pc.install, secret_store=pc.secrets) == 1
    output = capsys.readouterr()
    assert "RESULT server_error" in output.out
    assert all(value not in " ".join(argv) + output.out + output.err for value in (_CODE, normalized, _ACCOUNT, _SID))
    assert not pc.code_file.exists()
    pc.code_file.write_text(_CODE, encoding="utf-8")
    assert run_setup_cli(argv, platform="darwin") == 2
    assert not pc.code_file.exists()


def test_f4_5_pair_again_keeps_the_childs_data(tmp_path: Path, connection_dir: Path) -> None:
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(reply).result_code == "ok"
    previous = pc.request
    for name in ("policy.json", "state.json", "policy.floor"):
        (pc.data / name).write_bytes(b"saved")
    pc.host.calls.clear()

    def before_response() -> None:
        assert pc.host.service.state == "RUNNING"
        assert all(call[0] != "stop_service" for call in pc.host.calls)

    new = reply.model_copy(update={"device_id": uuid4()})
    assert pc.run(new, before_response=before_response).result_code == "ok"
    assert all((pc.data / name).read_bytes() == b"saved" for name in ("policy.json", "state.json", "policy.floor"))
    assert previous is not None and pc.request is not None
    assert pc.request.fingerprint_hash == previous.fingerprint_hash
    assert pc.request.agent_pubkey != previous.agent_pubkey
    assert load_config(pc.data / "config.toml").device_id == str(new.device_id)


class _PowerCut(BaseException):
    """Stop setup without running its ordinary error handling."""


def test_power_cut_during_post_keeps_the_running_installation(tmp_path: Path, connection_dir: Path) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    original_config = _pair_running(pc, response)

    def cut_power() -> None:
        raise _PowerCut

    with pytest.raises(_PowerCut):
        pc.run(response, before_response=cut_power)
    _assert_running_installation(pc, original_config)


def test_pair_stop_failure_leaves_the_old_installation_startable(tmp_path: Path, connection_dir: Path) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    _pair_running(pc, response)
    installed = {path.name: path.read_bytes() for path in pc.data.iterdir() if path.is_file()}
    pc.host.failures["stop_service"] = "stop_failed"
    assert pc.run(_response()).result_code == "stop_failed"
    assert pc.host.service.state == "RUNNING"
    assert not bundle.provisioning_pending(pc.data)
    assert {path.name: path.read_bytes() for path in pc.data.iterdir() if path.is_file()} == installed


def test_pair_switches_children_on_the_same_account(tmp_path: Path, connection_dir: Path) -> None:
    pc, first = _Pairing(tmp_path, connection_dir), _response()
    _pair_running(pc, first)
    second = _response()
    assert pc.run(second).result_code == "ok"
    assert load_config(pc.data / "config.toml").child_id == str(second.child_id)
    assert ProfileStore(pc.data / "profiles.json").load() == {_SID: str(second.child_id)}
    assert pc.host.service.state == "RUNNING"


@pytest.mark.parametrize("restore_fails", [False, True])
def test_pair_restores_dns_after_an_install_failure(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, restore_fails: bool
) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    original_config = _pair_running(pc, response)
    events: list[str] = []

    def fail_install(*args: object, **kwargs: object) -> None:
        assert pc.host.service.state == "STOPPED"
        assert bundle.provisioning_child_matches(pc.data, str(response.child_id))
        events.append("install_failed")
        raise bundle.BundleError("fixture_install_failed")

    def restore_dns() -> None:
        assert pc.host.service.state == "STOPPED"
        events.append("restore_dns")
        if restore_fails:
            raise SetupHostError("fixture_dns_failed")

    monkeypatch.setattr(pair, "apply_bundle", fail_install)
    result = pc.run(response, restore_dns=restore_dns)
    assert result.result_code == "fixture_install_failed"
    assert events == ["install_failed", "restore_dns"]
    assert (pc.data / "config.toml").read_bytes() == original_config
    assert bundle.provisioning_pending(pc.data)


def test_pair_restores_dns_before_post_on_a_stopped_service(tmp_path: Path, connection_dir: Path) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    _pair_running(pc, response)
    pc.host.stop_service("OGKService")
    events: list[str] = []
    result = pc.run(
        response, before_response=lambda: events.append("post"), restore_dns=lambda: events.append("restore_dns")
    )
    assert result.result_code == "ok"
    assert events == ["restore_dns", "post"]


def test_pair_refusal_preserves_the_marker_from_an_interrupted_run(tmp_path: Path, connection_dir: Path) -> None:
    pc, response = _Pairing(tmp_path, connection_dir), _response()
    _pair_running(pc, response)
    pc.host.stop_service("OGKService")
    bundle.mark_provisioning_pending(pc.data, child_id=response.child_id)

    def refuse() -> None:
        raise enroll.EnrollmentError("code_used")

    assert pc.run(response, before_response=refuse).result_code == "code_used"
    assert bundle.provisioning_child_matches(pc.data, str(response.child_id))
    assert pc.run(response).result_code == "ok"
    assert not bundle.provisioning_pending(pc.data)


@pytest.mark.parametrize("already_paired", [False, True], ids=["fresh", "already-paired"])
@pytest.mark.parametrize(
    "step",
    [
        "staged_child",
        "ogk-ca.pem",
        "keys.json",
        "refresh_token",
        "agent_private_key",
        "refresh_uncertain",
        "plain_token_removed",
        "plain_secret_removed",
        "profiles.json",
        "lock_secrets_dir",
        "config.toml",
        "marker_removed",
    ],
)
def test_f4_5_interrupted_pairing_is_repaired_by_a_new_code(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, step: str, already_paired: bool
) -> None:
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    if already_paired:
        _pair_running(pc, _response())
    _interrupt_pairing(pc, reply, monkeypatch, step)
    assert pc.host.service.state != "RUNNING"
    assert bundle.provisioning_pending(pc.data) == (step != "marker_removed")
    monkeypatch.setattr(agent, "service_data_dir", lambda **_: pc.data)
    if step != "marker_removed":
        with pytest.raises(RuntimeError, match="provision_incomplete"):
            agent.build_production_agent(platform="darwin")
    assert pc.request is not None
    previous = pc.request
    assert pc.run(reply.model_copy(update={"device_id": uuid4()})).result_code == "ok"
    assert pc.request.fingerprint_hash == previous.fingerprint_hash
    assert pc.request.code != previous.code
    assert pc.host.service.state == "RUNNING"


def _interrupt_pairing(pc: _Pairing, reply: EnrollResponse, monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    """Cut power immediately after each durable pairing step, before the next one starts."""

    def cut_after(action: Callable[..., None], name: str) -> Callable[..., None]:
        def run(*args: object, **kwargs: object) -> None:
            action(*args, **kwargs)
            if name == step or (name == "write" and isinstance(args[0], Path) and args[0].name == step):
                raise _PowerCut

        return run

    with monkeypatch.context() as interrupted:

        def write(destination: Path, raw: bytes) -> None:
            name = (
                "staged_child"
                if destination.name == bundle.PROVISION_PENDING_FILENAME and raw.startswith(b"child_id")
                else "write"
            )
            if name == "staged_child":
                assert pc.host.service.state != "RUNNING"
            cut_after(atomic_write, name)(destination, raw)

        atomic_write = bundle._write_atomic
        interrupted.setattr(bundle, "_write_atomic", write)
        interrupted.setattr(ProfileStore, "bind", cut_after(ProfileStore.bind, "profiles.json"))
        interrupted.setattr(pc.host, "lock_secrets_dir", cut_after(pc.host.lock_secrets_dir, "lock_secrets_dir"))
        save = pc.secrets.save
        interrupted.setattr(pc.secrets, "save", lambda name, value: cut_after(save, name)(name, value))
        interrupted.setattr(pc.secrets, "delete", cut_after(pc.secrets.delete, "refresh_uncertain"))
        unlink = Path.unlink

        def remove(path: Path, *, missing_ok: bool = False) -> None:
            steps = {
                pc.data / bundle.PROVISION_PENDING_FILENAME: "marker_removed",
                pc.data / "refresh_token": "plain_token_removed",
                pc.data / "secrets" / "refresh_token": "plain_secret_removed",
            }
            cut_after(unlink, steps.get(path, "remove"))(path, missing_ok=missing_ok)

        interrupted.setattr(Path, "unlink", remove)
        with pytest.raises(_PowerCut):
            pc.run(reply)


def test_f4_1_mapped_account_is_refused_before_the_code_is_used(tmp_path: Path, connection_dir: Path) -> None:
    pc = _Pairing(tmp_path, connection_dir)
    original_config = _pair_running(pc, _response())
    previous_request = pc.request
    profiles = ProfileStore(pc.data / "profiles.json")
    (paired_child,) = profiles.children()
    profiles.bind("S-1-5-21-1-2-3-2002", paired_child)  # the paired child stays, on another account
    profiles.bind(_SID, uuid4())
    assert pc.run(_response()).result_code == "account_mapped"
    assert pc.request is previous_request
    assert not pc.code_file.exists()
    _assert_running_installation(pc, original_config)


async def test_dev_server_issues_and_claims_a_code_once(connection_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The local demo gives setup the same success and used-code answers as production."""
    from devkit.dev_server import DevServerState, create_app

    state = DevServerState()
    child = uuid4()
    app = create_app(state)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1") as client:
        body = {"child_id": str(child)}
        assert (await client.post("/dev/enroll-codes", json=body)).status_code == 401
        issued = await client.post("/dev/enroll-codes", json=body, headers={"X-Dev-Token": state.admin_token})
    assert issued.status_code == 201
    monkeypatch.setattr(
        enroll,
        "make_client",
        lambda config, version, **kwargs: httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=f"{config.server_url}/api/v1/"
        ),
    )
    connection = validate_connection_folder(connection_dir)
    code = issued.json()["code"]
    response = await enroll.enroll(connection, code, "a" * 64, _KEY)
    assert response.child_id == child
    assert response.device_id in state.devices
    with pytest.raises(enroll.EnrollmentError, match=r"^code_used$"):
        await enroll.enroll(connection, code, "a" * 64, _KEY)


def _server(root: Path) -> tuple[Database, FastAPI, FixedClock]:
    """Use a file database and real signing keys, as the server API tests do."""
    keys = {}
    for name in ("token", "policy", "lookup", "data"):
        path = root / f"{name}.key"
        raw = Ed25519PrivateKey.generate().private_bytes_raw() if name in {"token", "policy"} else os.urandom(32)
        path.write_bytes(raw)
        path.chmod(0o600)
        keys[name] = path
    url = f"sqlite+aiosqlite:///{root / 'ogk.db'}"
    clock = FixedClock(datetime.now(UTC).replace(microsecond=0))
    settings = Settings(
        database_url=url,
        token_key_file=keys["token"],
        token_kid="tok-test",
        policy_key_file=keys["policy"],
        policy_kid="srv-test",
        lookup_key_file=keys["lookup"],
        data_key_file=keys["data"],
        public_origin="https://ogk.test",
    )
    return Database(url), create_app(settings, clock=clock), clock


async def _family(db: Database, app: FastAPI) -> tuple[Actor, UUID]:
    """Insert a family using the server's field encryption, as the signup path would."""
    parent_id, child_id = uuid4(), uuid4()
    encrypt = app.state.field_cipher.encrypt
    async with db.sessions() as session, session.begin():
        session.add(
            Parent(
                id=parent_id,
                email_enc=encrypt(EncryptedColumn.PARENT_EMAIL, parent_id, "parent@example.test"),
                email_hash="a" * 64,
                pw_hash="fixture",
                account_name_enc=encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent_id, "Parent"),
            )
        )
        await session.flush()
        session.add(
            Child(
                id=child_id,
                parent_id=parent_id,
                display_name_enc=encrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child_id, "Child"),
                birth_year_enc=encrypt(EncryptedColumn.CHILD_BIRTH_YEAR, child_id, "2016"),
            )
        )
    return Actor.parent(parent_id), child_id


async def test_f4_5_paired_agent_gets_its_first_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, app, clock = _server(tmp_path)
    try:
        async with db.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
            await connection.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)"))
            await connection.execute(text("INSERT INTO alembic_version VALUES (:rev)"), {"rev": SCHEMA_REVISION})
        async with app.router.lifespan_context(app):
            parent, child = await _family(db, app)
            await _publish(db, app, clock, parent, child)
            code = await _issue_code(db, app, clock, parent, child)
            await _pair_and_activate(tmp_path, monkeypatch, app, code, child)
    finally:
        await db.dispose()


async def _issue_code(db: Database, app: FastAPI, clock: FixedClock, parent: Actor, child: UUID) -> str:
    """Call the parent's real code endpoint with a session and matching CSRF header."""
    session_id, id_hash = new_session_id()
    csrf = new_csrf_secret()
    async with db.sessions() as session, session.begin():
        session.add(
            ParentSession(
                id_hash=id_hash,
                parent_id=parent.id,
                expires_at=clock.wall() + timedelta(hours=1),
                csrf_secret=csrf,
            )
        )
    origin = "https://ogk.test"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=origin) as client:
        response = await client.post(
            "/api/v1/enroll-codes",
            json={"child_id": str(child), "consent_version": CONSENT_VERSION, "child_consent_confirmed": True},
            headers={"Cookie": f"{SESSION_COOKIE}={session_id}", "Origin": origin, "X-CSRF-Token": csrf},
        )
    assert response.status_code == 201
    code: str = response.json()["code"]
    return code


async def _publish(db: Database, app: FastAPI, clock: FixedClock, parent: Actor, child: UUID) -> None:
    """Store a signed rule through the server rather than handcrafting the reply."""
    from ogk_server.infra.models import Policy

    now = clock.wall()
    expires = now + timedelta(days=1)
    schedule = Schedule.all_open().to_b64()
    body = {
        "policy_id": str(uuid4()),
        "child_id": str(child),
        "version": 1,
        "issued_at": now.isoformat(),
        "expires_at": expires.isoformat(),
        "tz": "UTC",
        "quota_min": {"weekday": 90, "weekend": 120},
        "schedule": {"weekday": schedule, "weekend": schedule},
        "budgets": [],
        "apps": [],
        "domains": [],
        "category_verdicts": {},
        "safesearch": "strict",
        "set_by": {"display": "Parent", "at": now.isoformat()},
    }
    signer = app.state.policy_signer
    async with db.sessions() as session, session.begin():
        session.add(
            Policy(
                child_id=child,
                version=1,
                body=body,
                signature=signer.sign(body),
                kid=signer.kid,
                issued_at=now,
                expires_at=expires,
                created_by=parent.id,
            )
        )


async def _pair_and_activate(root: Path, monkeypatch: pytest.MonkeyPatch, app: FastAPI, code: str, child: UUID) -> None:
    """Use ASGI in place of TCP so the full application exchange also runs in a sandbox."""
    ca = generate_dev_ca(root / "connection")
    (ca.ca_pem.parent / "config.toml").write_text(
        f'server_url = "https://127.0.0.1"\nca_file = "ca.pem"\nspki_pins = ["{ca.pin}"]\n',
        encoding="utf-8",
    )

    def http(config: AgentConfig, version: str, *, ca_pem: bytes | None = None) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=f"{config.server_url}/api/v1/", transport=httpx.ASGITransport(app=app))

    monkeypatch.setattr(enroll, "make_client", http)
    monkeypatch.setattr(
        connected_wiring, "make_transport", lambda config, version: (http(config, version), make_tls_context(config))
    )
    pc = _Pairing(root, ca.ca_pem.parent)
    pc.code_file.write_text(code, encoding="utf-8")
    result = await asyncio.to_thread(
        pair.run_pair,
        host=pc.host,
        child_account=_ACCOUNT,
        install_dir=pc.install,
        data_dir=pc.data,
        connection_dir=pc.connection,
        code_file=pc.code_file,
        secret_store=pc.secrets,
    )
    assert result.result_code == "ok"
    monkeypatch.setattr(agent, "service_data_dir", lambda **_: pc.data)
    monkeypatch.setattr(agent, "configure_logging", lambda _: None)
    sessions = FakeSessionInfo(active=1)
    sessions.set_sid(_SID)  # the paired account is at the console, so its child's rules apply
    context = agent._production_context
    monkeypatch.setattr(agent, "_production_context", lambda *args: (*context(*args)[:3], sessions))
    runtime = await asyncio.to_thread(agent.build_production_agent, platform="darwin", secret_store=pc.secrets)
    await _assert_policy_activated(runtime, child)


async def _assert_policy_activated(runtime: agent.Agent, child: UUID) -> None:
    """Watch the running service apply the policy, which requires a valid pinned signature."""
    activated = asyncio.Event()

    async def on_policy(_: PolicyActivated) -> None:
        activated.set()

    runtime.bus.subscribe(PolicyActivated, on_policy)
    task = asyncio.create_task(runtime.run())
    try:
        await asyncio.wait_for(activated.wait(), 5)
        engine = next(module for module in runtime.modules if isinstance(module, PolicyEngine))
        assert engine.active_policy is not None and engine.active_policy.child_id == str(child)
    finally:
        runtime.request_stop()
        await asyncio.wait_for(task, 8)


@pytest.mark.parametrize("account_first", [True, False], ids=["account-first", "code-first"])
def test_pair_removes_code_when_account_path_cannot_be_removed(
    tmp_path: Path, connection_dir: Path, capsys: pytest.CaptureFixture[str], account_first: bool
) -> None:
    """An invalid account file path must never prevent cleanup of the pairing code."""
    pc = _Pairing(tmp_path, connection_dir)
    pc.code_file.write_text(_CODE, encoding="utf-8")
    account = tmp_path / "account"
    account.mkdir()
    account_args = ["--child", str(account)]
    code_args = ["--code-file", str(pc.code_file)]
    inputs = account_args + code_args if account_first else code_args + account_args
    argv = ["pair", "--connection", str(connection_dir), *inputs]
    assert run_setup_cli(argv, host=pc.host, data_dir=pc.data) == 1
    assert capsys.readouterr().out.splitlines()[-1] == "RESULT child_not_found"
    assert not pc.code_file.exists()


def test_pair_again_keeps_existing_service_settings(tmp_path: Path, connection_dir: Path) -> None:
    """Changing credentials must preserve the service's previously selected lock and DNS modes."""
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(reply).result_code == "ok"
    config_path = pc.data / "config.toml"
    original = config_path.read_text(encoding="utf-8")
    text = original.replace('lock_mode = "overlay"', 'lock_mode = "windows"')
    assert text != original
    assert 'lock_mode = "windows"' in text.splitlines()
    for key, old, new in (
        ("language", "vi", "en"),
        ("dot_mode", "off", "opportunistic"),
    ):
        text = text.replace(f'{key} = "{old}"', f'{key} = "{new}"')
    config_path.write_text(text, encoding="utf-8")
    assert pc.run(reply.model_copy(update={"device_id": uuid4()})).result_code == "ok"
    config = load_config(config_path)
    assert (config.language, config.lock_mode, config.dot_mode) == ("en", "windows", "opportunistic")
    assert 'lock_mode = "windows"' in config_path.read_text(encoding="utf-8").splitlines()


async def test_enrollment_rejects_a_manually_constructed_plain_http_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The public enrollment function must also reject insecure development URLs."""
    config = AgentConfig(server_url="http://127.0.0.1", allow_insecure_dev=True)
    connection = pair.Connection(config, b"")
    _fake_client(monkeypatch, lambda _: pytest.fail("enrollment attempted HTTP"))
    with pytest.raises(enroll.EnrollmentError, match=r"^untrusted$"):
        await enroll.enroll(connection, _CODE, "a" * 64, _KEY)


def test_dev_server_prints_the_admin_token_at_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The demo operator can copy the credential from the startup line."""
    from devkit import dev_server

    apps: list[FastAPI] = []

    def serve(application: FastAPI, **_: object) -> None:
        apps.append(application)

    monkeypatch.setattr(dev_server.uvicorn, "run", serve)
    key = tmp_path / "server.key"
    argv = ["--cert", str(tmp_path / "server.pem"), "--key", str(key)]
    assert dev_server.main(argv) == 0
    assert len(apps) == 1
    prefix = "DEV admin token (send in X-Dev-Token header): "
    output = capsys.readouterr().out.strip()
    assert output.startswith(prefix)
    assert output.removeprefix(prefix)


def test_pair_again_repairs_a_different_child_after_the_new_map_was_written(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When config still names the old child, the marker explains the already installed binding."""
    pc = _Pairing(tmp_path, connection_dir)
    assert pc.run(_response()).result_code == "ok"
    new_account = "student-other-fixture"
    pc.host.accounts[new_account] = "standard"
    monkeypatch.setattr(pc.host, "account_sid", lambda _: "S-1-5-21-1-2-3-1002")
    next_reply = _response()
    bind = ProfileStore.bind

    def cut_after_bind(self: ProfileStore, sid: str, child_id: str | UUID) -> None:
        bind(self, sid, child_id)
        raise _PowerCut

    pc.account = new_account
    with monkeypatch.context() as interruption:
        interruption.setattr(ProfileStore, "bind", cut_after_bind)
        with pytest.raises(_PowerCut):
            pc.run(next_reply)
    assert bundle.provisioning_pending(pc.data)
    assert pc.run(next_reply.model_copy(update={"device_id": uuid4()})).result_code == "ok"


def test_one_broken_adapter_does_not_stop_the_repair(tmp_path: Path, connection_dir: Path) -> None:
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(reply).result_code == "ok"
    pc.host.stop_service("OGKService")

    def restore_dns() -> None:
        raise OSError("private adapter name")

    assert pc.run(reply, restore_dns=restore_dns).result_code == "ok"


def test_f4_5_the_folder_is_closed_to_the_child_before_anything_is_written(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pc = _Pairing(tmp_path, connection_dir)
    harden = pc.host.harden_data_dir

    def first(path: Path) -> None:
        assert not path.exists() or not any(path.iterdir())
        harden(path)
        monkeypatch.setattr(pc.host, "harden_data_dir", harden)

    monkeypatch.setattr(pc.host, "harden_data_dir", first)
    assert pc.run(_response()).result_code == "ok"


def test_a_windows_failure_keeps_its_own_code(tmp_path: Path, connection_dir: Path) -> None:
    pc = _Pairing(tmp_path, connection_dir)
    pc.host._account_sids.clear()
    result = pc.run(_response())
    assert (result.exit_code, result.result_code) == (1, "account_lookup_failed")


def test_a_developer_bundle_for_another_child_does_not_block_later_pairing(
    tmp_path: Path, connection_dir: Path
) -> None:
    pc, reply = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(reply).result_code == "ok"
    other = str(uuid4())
    text_ = (pc.data / "config.toml").read_text(encoding="utf-8").replace(str(reply.child_id), other)
    developer = bundle.ValidatedBundle(text_, tmp_path / "keys.json", None, b"r" * 43)
    (tmp_path / "keys.json").write_bytes((pc.data / "keys.json").read_bytes())
    bundle.apply_bundle(developer, data_dir=pc.data, secret_store=pc.secrets)
    assert ProfileStore(pc.data / "profiles.json").children() == frozenset()
    assert pc.run(_response()).result_code == "ok"


def test_pair_again_forgets_the_sync_flags_of_the_old_pairing(tmp_path: Path, connection_dir: Path) -> None:
    """What the old server confirmed about its bindings says nothing about the new device."""
    pc = _Pairing(tmp_path, connection_dir)
    _pair_running(pc, _response())
    (pc.data / "sync_state.json").write_text('{"had_multiple_profiles": true}', encoding="utf-8")
    assert pc.run(_response()).result_code == "ok"
    assert not (pc.data / "sync_state.json").exists()


def test_f4_1_pair_again_frees_the_accounts_of_the_other_children(tmp_path: Path, connection_dir: Path) -> None:
    """The server drops the sibling bindings of the old device, so the PC must be able to add them again."""
    pc, first = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(first).result_code == "ok"
    store = ProfileStore(pc.data / "profiles.json")
    store.bind("S-1-5-21-1-2-3-2002", uuid4())
    assert pc.run(first).result_code == "children_released"
    assert store.children() == {str(first.child_id)}


_SIBLING_SID = "S-1-5-21-1-2-3-2002"


def test_f4_5_pair_again_for_the_child_left_after_the_first_was_removed(tmp_path: Path, connection_dir: Path) -> None:
    """`config.toml` still names the removed child; that must not lock out the one who stayed."""
    pc, first, second = _Pairing(tmp_path, connection_dir), _response(), _response()
    assert pc.run(first).result_code == "ok"
    store = ProfileStore(pc.data / "profiles.json")
    store.bind(_SIBLING_SID, second.child_id)
    store.unbind(first.child_id)  # what a removal of the first child leaves behind
    pc.account = "sibling-fixture"
    pc.host.accounts[pc.account] = "standard"
    pc.host._account_sids[pc.account] = _SIBLING_SID
    assert pc.run(second).result_code == "ok"
    assert store.load() == {_SIBLING_SID: str(second.child_id)}


def test_f4_1_pair_again_still_refuses_the_siblings_account(tmp_path: Path, connection_dir: Path) -> None:
    pc, first = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(first).result_code == "ok"
    ProfileStore(pc.data / "profiles.json").bind(_SIBLING_SID, uuid4())
    pc.account = "sibling-fixture"
    pc.host.accounts[pc.account] = "standard"
    pc.host._account_sids[pc.account] = _SIBLING_SID
    assert pc.run(_response()).result_code == "account_mapped"


@pytest.mark.parametrize("siblings", [1, 2])
def test_f4_1_pair_again_says_how_many_children_must_be_added_again(
    tmp_path: Path, connection_dir: Path, siblings: int
) -> None:
    pc, first = _Pairing(tmp_path, connection_dir), _response()
    assert pc.run(first).result_code == "ok"
    for number in range(siblings):
        ProfileStore(pc.data / "profiles.json").bind(f"S-1-5-21-1-2-3-{3000 + number}", uuid4())
    result = pc.run(first)
    assert (result.exit_code, result.result_code) == (0, "children_released")
    assert (result.message_key, result.params) == ("installer.pair.children_released", {"count": siblings})
    vietnamese, english = bilingual_message(result.message_key, **result.params)
    assert str(siblings) in vietnamese and str(siblings) in english
    assert ("children" in english) is (siblings > 1)
    assert pc.run(first).result_code == "ok"  # nobody is left to release


def test_pair_again_drops_the_old_devices_removal_list_and_requests(tmp_path: Path, connection_dir: Path) -> None:
    """A removal left by the old device would wipe the child that was just paired."""
    pc, first = _Pairing(tmp_path, connection_dir), _response()
    _pair_running(pc, first)
    leftovers = ["deprovision.json", "add_child.request.json", "add_child.result.json"]
    leftovers.append(f"add_child.request.json.{'a' * 32}.tmp")
    for name in leftovers:
        (pc.data / name).write_text("{}", encoding="utf-8")
    assert pc.run(first.model_copy(update={"device_id": uuid4()})).result_code == "ok"
    assert [name for name in leftovers if (pc.data / name).exists()] == []


def test_f4_5_pair_again_finishes_a_removal_the_parent_ordered(tmp_path: Path, connection_dir: Path) -> None:
    """The parent asked for this data to be deleted: a new pairing must not keep it (PRIVACY.md)."""
    pc, first, gone = _Pairing(tmp_path, connection_dir), _response(), str(uuid4())
    _pair_running(pc, first)
    ProfileStore(pc.data / "profiles.json").bind("S-1-5-21-1-2-3-1099", gone)
    paths = ChildPaths.for_child(pc.data, gone)
    files = [paths.policy, paths.floor, paths.state, paths.rule_changes]
    kept = ChildPaths.for_child(pc.data, str(first.child_id)).state
    for file in (*files, kept):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("{}", encoding="utf-8")
    DeprovisionStore(pc.data / "deprovision.json").add(gone, started_at=datetime.now(UTC))

    result = pc.run(first.model_copy(update={"device_id": uuid4()}))

    assert result.result_code == "ok"  # nobody asks the parent to add a removed child again
    assert [file for file in files if file.exists()] == []
    assert kept.exists()
    assert ProfileStore(pc.data / "profiles.json").children() == {str(first.child_id)}
    assert not (pc.data / "deprovision.json").exists()


def test_f4_1_profile_map_is_admin_only(tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The folder has its SYSTEM and Administrators rights before the map is written into it (T-109 §5)."""
    pc = _Pairing(tmp_path, connection_dir)
    hardened_at_write: list[bool] = []
    bind = ProfileStore.bind

    def record(self: ProfileStore, sid: str, child_id: str | UUID) -> None:
        hardened_at_write.append(pc.data in pc.host.hardened_dirs)
        bind(self, sid, child_id)

    monkeypatch.setattr(ProfileStore, "bind", record)
    assert pc.run(_response()).result_code == "ok"
    assert hardened_at_write == [True]


def _stopped_pc(tmp_path: Path, connection_dir: Path) -> _Pairing:
    """A paired PC after the wizard ran `setup stop`: the adapters still point to the stopped DNS proxy."""
    pc = _Pairing(tmp_path, connection_dir)
    _pair_running(pc, _response())
    pc.host.stop_service("OGKService")
    return pc


@pytest.mark.parametrize("restore_fails", [False, True])
@pytest.mark.parametrize(
    "failure",
    ["code_malformed", "child_not_found", "bundle_invalid_config", "lock_busy", "account_mapped", "acl_harden_failed"],
)
def test_f4_5_a_refusal_before_the_code_is_sent_gives_dns_back(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, failure: str, restore_fails: bool
) -> None:
    """Nothing answers on 127.0.0.1 while the service is stopped, so every refusal must restore the adapters."""
    pc = _stopped_pc(tmp_path, connection_dir)
    previous, expected = pc.request, failure
    if failure == "code_malformed":
        monkeypatch.setattr(pair, "_read_code_file", _raise(enroll.EnrollmentError(failure)))
    elif failure == "child_not_found":
        pc.host.accounts.clear()
    elif failure == "bundle_invalid_config":
        (connection_dir / "config.toml").write_text("server_url = 1\n", encoding="utf-8")
    elif failure == "lock_busy":
        monkeypatch.setattr(pair.FileWriterLock, "acquire", _raise(OSError("busy")))
        expected = "apply_error"
    elif failure == "account_mapped":
        profiles = ProfileStore(pc.data / "profiles.json")
        (paired_child,) = profiles.children()
        profiles.bind(_SIBLING_SID, paired_child)
        profiles.bind(_SID, uuid4())
    else:
        pc.host.failures["harden_data_dir"] = failure
    states: list[str | None] = []

    def restore_dns() -> None:
        states.append(pc.host.service.state)
        if restore_fails:
            raise OSError("private adapter name")

    result = pc.run(_response(), restore_dns=restore_dns)
    assert (result.exit_code, result.result_code) == (1, expected)
    assert states == ["STOPPED"]
    assert pc.request is previous
    assert pc.data / "secrets" in pc.host.locked_dirs


def _raise(error: Exception) -> Callable[..., None]:
    def fail(*args: object, **kwargs: object) -> None:
        raise error

    return fail


@pytest.mark.parametrize("step", ["read_hide_fast_user_switching", "install_or_update_service", "start_service"])
def test_f4_5_a_service_that_cannot_start_gives_dns_back(tmp_path: Path, connection_dir: Path, step: str) -> None:
    """The marker is already removed here, so it must not decide whether DNS is restored."""
    pc = _Pairing(tmp_path, connection_dir)
    _pair_running(pc, _response())
    pc.host.failures[step] = "fixture_start_failed"
    states: list[str | None] = []
    result = pc.run(_response(), restore_dns=lambda: states.append(pc.host.service.state))
    assert result.result_code == "fixture_start_failed"
    assert not bundle.provisioning_pending(pc.data)
    assert states == ["STOPPED"]
    assert pc.data / "secrets" in pc.host.locked_dirs


@pytest.mark.parametrize("state", ["STOPPED", "RUNNING", "START_PENDING"])
def test_f4_5_an_unhealthy_service_gives_dns_back_only_when_it_stopped(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    pc = _Pairing(tmp_path, connection_dir)
    _pair_running(pc, _response())

    def unhealthy(*args: object, **kwargs: object) -> StepResult:
        pc.host.service = ServiceInfo(exists=True, bin_path=pc.host.service.bin_path, state=state)
        return StepResult(1, "service_unhealthy", "installer.service_unhealthy")

    monkeypatch.setattr(pair, "start_applied_service", unhealthy)
    restored: list[bool] = []
    result = pc.run(_response(), restore_dns=lambda: restored.append(True))
    assert result.result_code == "service_unhealthy"
    assert restored == ([True] if state == "STOPPED" else [])


def test_f4_5_a_failed_marker_gives_dns_back(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The service is already stopped when the marker is written, and there is no marker yet."""
    pc = _Pairing(tmp_path, connection_dir)
    _pair_running(pc, _response())
    monkeypatch.setattr(pair, "mark_provisioning_pending", _raise(bundle.BundleError("fixture_disk_full")))
    restored: list[bool] = []
    result = pc.run(_response(), restore_dns=lambda: restored.append(True))
    assert (result.result_code, restored) == ("fixture_disk_full", [True])


def test_a_setup_without_administrator_rights_does_not_touch_dns(tmp_path: Path, connection_dir: Path) -> None:
    pc = _stopped_pc(tmp_path, connection_dir)
    pc.host.elevated = False
    restored: list[bool] = []
    result = pc.run(_response(), restore_dns=lambda: restored.append(True))
    assert (result.result_code, restored) == ("not_elevated", [])


def test_an_unsafe_data_folder_is_not_used_to_restore_dns(tmp_path: Path, connection_dir: Path) -> None:
    """A child who can write there could put any DNS server into the saved settings."""
    pc = _stopped_pc(tmp_path, connection_dir)
    pc.host.path_security[pc.data] = PathSecurity(
        exists=True, is_reparse=False, owner_sid=SID_SYSTEM, non_admin_writable=True
    )
    pc.host.locked_secrets_dirs.clear()
    restored: list[bool] = []
    result = pc.run(_response(), restore_dns=lambda: restored.append(True))
    assert (result.result_code, restored) == ("unsafe_path", [])
    assert pc.host.locked_secrets_dirs == []


@pytest.mark.parametrize("contents", [None, b"\xff", b"  "], ids=["missing", "not-text", "empty"])
def test_f4_5_an_unusable_account_file_gives_dns_back(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch, contents: bytes | None
) -> None:
    pc = _stopped_pc(tmp_path, connection_dir)
    (pc.data / "dns_backup.json").write_text("[]", encoding="utf-8")
    account = tmp_path / "account.txt"
    if contents is not None:
        account.write_bytes(contents)
    pc.code_file.write_text(_CODE, encoding="utf-8")
    states: list[str | None] = []
    monkeypatch.setattr(cli, "restore_adapters", lambda *_: states.append(pc.host.service.state))
    argv = ["pair", "--child", str(account), "--connection", str(connection_dir), "--code-file", str(pc.code_file)]
    dns = FakeDnsConfigurator()
    assert run_setup_cli(argv, host=pc.host, data_dir=pc.data, install_dir=pc.install, dns_configurator=dns) == 1
    assert states == ["STOPPED"]
    assert not pc.code_file.exists()


def _removal_list(pc: _Pairing) -> bytes:
    path = pc.data / "deprovision.json"
    DeprovisionStore(path).add(uuid4(), started_at=datetime.now(UTC))
    return path.read_bytes()


def test_f4_5_an_unreadable_removal_list_stops_before_the_code_is_sent(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The parent ordered a deletion: a list that is only locked for a moment must not be lost."""
    pc = _Pairing(tmp_path, connection_dir)
    original_config = _pair_running(pc, _response())
    listed, previous = _removal_list(pc), pc.request
    monkeypatch.setattr(deprovision, "read_bytes_with_retry", _raise(PermissionError("in use")))
    assert pc.run(_response()).result_code == "removal_list_unreadable"
    assert pc.request is previous
    assert (pc.data / "deprovision.json").read_bytes() == listed
    _assert_running_installation(pc, original_config)


def test_f4_5_a_removal_list_that_becomes_unreadable_after_the_answer_is_kept(
    tmp_path: Path, connection_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The running service may write the list during the call, so it is read again once the service stopped."""
    pc = _Pairing(tmp_path, connection_dir)
    original_config = _pair_running(pc, _response())
    listed = _removal_list(pc)
    restored: list[bool] = []

    def lock_file() -> None:
        monkeypatch.setattr(deprovision, "read_bytes_with_retry", _raise(PermissionError("in use")))

    result = pc.run(_response(), before_response=lock_file, restore_dns=lambda: restored.append(True))
    assert (result.result_code, restored) == ("removal_list_unreadable", [True])
    assert (pc.data / "deprovision.json").read_bytes() == listed
    # Nothing was replaced yet, so the old installation can still start.
    assert (pc.data / "config.toml").read_bytes() == original_config
    assert not bundle.provisioning_pending(pc.data)


def test_f4_5_a_removal_ordered_during_the_call_is_finished(tmp_path: Path, connection_dir: Path) -> None:
    pc, first, gone = _Pairing(tmp_path, connection_dir), _response(), str(uuid4())
    _pair_running(pc, first)
    ProfileStore(pc.data / "profiles.json").bind(_SIBLING_SID, gone)
    state = ChildPaths.for_child(pc.data, gone).state
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text("{}", encoding="utf-8")

    def order_removal() -> None:
        DeprovisionStore(pc.data / "deprovision.json").add(gone, started_at=datetime.now(UTC))

    assert pc.run(first, before_response=order_removal).result_code == "ok"
    assert not state.exists()
