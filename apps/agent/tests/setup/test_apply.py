"""TDD tests for `setup apply` (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.setup_host import FakeSetupHost, dword_value
from ogk_agent.platform.setup_ports import REG_DWORD, RegistryValue
from ogk_agent.service.status import StatusWriter
from ogk_agent.setup.apply import run_apply
from ogk_agent.setup.install_state import INSTALL_STATE_FILENAME, load_install_state


def _write_healthy_status(data_dir: Path) -> None:
    writer = StatusWriter(data_dir / "status.json")
    writer.write(
        {
            "phase": "SUSPENDED_NO_UI",
            "used_sec": 0,
            "remaining_sec": 3600,
            "quota_sec": 3600,
            "flags": [],
            "policy_version": 1,
            "last_policy_error": None,
            "offline_mode": "normal",
            "gate_open": False,
            "budgets_left": {},
        },
        updated_at=datetime(2026, 12, 18, 10, 0, tzinfo=UTC),
    )


def test_t060_apply_fresh_install_hardens_provisions_registers_and_starts(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    bundle = make_bundle(refresh_token="fresh-token-xyz")
    secrets = FakeSecretStore()

    class StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = StartingHost(
        elevated=True,
        accounts={"kid": "standard"},
        hide_fast_user_switching=RegistryValue(exists=False),
    )

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        secret_store=secrets,
        sleep=lambda _s: None,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    assert secrets.load("refresh_token") == b"fresh-token-xyz"
    assert host.service.exists is True
    assert host.service.state == "RUNNING"
    assert host.service.start_type == "auto"
    assert host.hide_fast_user_switching == dword_value(1)

    # Order: harden_data_dir BEFORE secrets are written, lock_secrets_dir AFTER, then service + start.
    call_names = [c[0] for c in host.calls]
    assert call_names.index("harden_data_dir") < call_names.index("lock_secrets_dir")
    assert call_names.index("install_or_update_service") < call_names.index("start_service")

    # Saved install_state remembers HideFastUserSwitching was absent before install.
    state = load_install_state(data_dir / INSTALL_STATE_FILENAME)
    assert state is not None
    assert state.hide_fast_user_switching.existed is False


def test_t060_apply_upgrade_keeps_existing_enrollment_and_install_state(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")
    (data_dir / "keys.json").write_text("ORIGINAL_KEYS", encoding="utf-8")
    (data_dir / INSTALL_STATE_FILENAME).write_text(
        '{"hide_fast_user_switching": {"existed": true, "reg_type": "REG_DWORD", "data": 0}}\n',
        encoding="utf-8",
    )
    _write_healthy_status(data_dir)

    bundle = make_bundle(refresh_token="should-not-overwrite")
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"original-token")

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = _StartingHost(
        elevated=True,
        accounts={"kid": "standard"},
        hide_fast_user_switching=dword_value(1),
    )

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        reprovision=False,
        secret_store=secrets,
        sleep=lambda _s: None,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    # Existing enrollment and install_state are untouched on a normal upgrade.
    assert secrets.load("refresh_token") == b"original-token"
    assert (data_dir / "keys.json").read_text(encoding="utf-8") == "ORIGINAL_KEYS"
    state = load_install_state(data_dir / INSTALL_STATE_FILENAME)
    assert state is not None
    assert state.hide_fast_user_switching.to_registry() == RegistryValue(exists=True, reg_type=REG_DWORD, data=0)


def test_t060_apply_reprovision_replaces_config_and_token(tmp_path: Path, make_bundle: Callable[..., Path]) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")
    _write_healthy_status(data_dir)

    bundle = make_bundle(refresh_token="new-token-999")
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"old-token")

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = _StartingHost(elevated=True, accounts={"kid": "standard"})

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        reprovision=True,
        secret_store=secrets,
        sleep=lambda _s: None,
    )

    assert result.exit_code == 0
    assert secrets.load("refresh_token") == b"new-token-999"


def test_t060_apply_fails_when_service_never_becomes_healthy(tmp_path: Path) -> None:
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    ticks = iter([0.0, 10.0, 40.0])

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        secret_store=FakeSecretStore(),
        sleep=lambda _s: None,
        monotonic=lambda: next(ticks),
        health_timeout_sec=30.0,
    )

    assert result.exit_code == 1
    assert result.result_code == "service_unhealthy"


def test_t060_apply_over_existing_data_folder_keeps_enrollment_cache_seen_and_backups_byte_identical(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """An upgrade `setup apply` without `--reprovision` keeps every state and backup file byte-identical."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)

    # Populate every existing enrollment, policy cache, seen-commands and backup file.
    preserved_files: dict[Path, bytes] = {
        data_dir / "config.toml": b'strategy = "degraded_safe"\ndevice_id = "dev-existing-01"\n',
        data_dir / "keys.json": b'{"keys": [{"kid": "k1", "pub": "orig"}]}\n',
        data_dir / "ca.pem": b"-----BEGIN CERTIFICATE-----\nORIG\n-----END CERTIFICATE-----\n",
        secrets_dir / "refresh_token.dpapi": b"\x01\x02\x03sealed-enrollment-blob\x00",
        data_dir / "policy.json": b'{"version": 7, "policy_id": "pol-7"}\n',
        data_dir / "seen_commands.json": b'{"cmd-001": 1734480000}\n',
        data_dir / "dns_backup.json": (
            b'[{"index": 1, "alias": "Ethernet", "family": "ipv4", "dhcp": false, "servers": ["8.8.8.8"]}]\n'
        ),
        data_dir / "doh_backup.json": b'{"chrome": {"existed": false}}\n',
        data_dir / INSTALL_STATE_FILENAME: (
            b'{"hide_fast_user_switching": {"existed": true, "reg_type": "REG_DWORD", "data": 0}}\n'
        ),
    }
    for path, raw in preserved_files.items():
        path.write_bytes(raw)
    _write_healthy_status(data_dir)

    bundle = make_bundle(refresh_token="new-bundle-token-ignored")
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"existing-sealed-token")

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = _StartingHost(
        elevated=True,
        accounts={"kid": "standard"},
        hide_fast_user_switching=dword_value(1),
    )

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        reprovision=False,
        secret_store=secrets,
        sleep=lambda _s: None,
    )

    assert result.exit_code == 0
    assert result.result_code == "ok"
    assert secrets.load("refresh_token") == b"existing-sealed-token"
    assert "remove_tree_safe" not in [c[0] for c in host.calls]
    for path, expected_bytes in preserved_files.items():
        assert path.is_file(), f"expected {path.name} to survive upgrade"
        assert path.read_bytes() == expected_bytes, f"{path.name} was modified during upgrade"


def test_t060_apply_reprovision_updates_enrollment_but_keeps_cache_seen_and_backups_byte_identical(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """`--reprovision` replaces enrollment files while leaving policy cache, seen commands and backups untouched."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_bytes(b'strategy = "degraded_safe"\n')
    (data_dir / "keys.json").write_bytes(b"OLD_KEYS")

    preserved_files: dict[Path, bytes] = {
        data_dir / "policy.json": b'{"version": 7, "policy_id": "pol-7"}\n',
        data_dir / "seen_commands.json": b'{"cmd-001": 1734480000}\n',
        data_dir / "dns_backup.json": (
            b'[{"index": 1, "alias": "Ethernet", "family": "ipv4", "dhcp": false, "servers": ["8.8.8.8"]}]\n'
        ),
        data_dir / "doh_backup.json": b'{"chrome": {"existed": false}}\n',
        data_dir / INSTALL_STATE_FILENAME: b'{"hide_fast_user_switching": {"existed": false}}\n',
    }
    for path, raw in preserved_files.items():
        path.write_bytes(raw)
    _write_healthy_status(data_dir)

    bundle = make_bundle(refresh_token="reprovisioned-token-42")
    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"old-token")

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = _StartingHost(elevated=True, accounts={"kid": "standard"})

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        reprovision=True,
        secret_store=secrets,
        sleep=lambda _s: None,
    )

    assert result.exit_code == 0
    assert secrets.load("refresh_token") == b"reprovisioned-token-42"
    assert (data_dir / "keys.json").read_bytes() != b"OLD_KEYS"
    for path, expected_bytes in preserved_files.items():
        assert path.read_bytes() == expected_bytes, f"{path.name} was modified during --reprovision"


def test_t060_apply_rejects_stale_status_json_without_new_publication(tmp_path: Path) -> None:
    """Item 11: a stale status.json from a prior run must not satisfy the health check."""
    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    _write_healthy_status(data_dir)  # stale snapshot from before upgrade

    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    ticks = iter([0.0, 10.0, 40.0])

    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        secret_store=FakeSecretStore(),
        sleep=lambda _s: None,
        monotonic=lambda: next(ticks),
        health_timeout_sec=30.0,
    )

    assert result.exit_code == 1
    assert result.result_code == "service_unhealthy"


def test_t060_apply_interrupted_provisioning_recovers_on_rerun(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """Item 12: config.toml is written last; if secret save fails, re-run provisions completely."""
    from ogk_agent.platform.ports import SecretStoreError

    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    # Give CA a name that would collide with dns_backup.json if not copied to a reserved name.
    bundle = make_bundle(refresh_token="recovered-token-123")
    (bundle / "ca.pem").rename(bundle / "dns_backup.json")
    cfg_text = (bundle / "config.toml").read_text(encoding="utf-8").replace("ca.pem", "dns_backup.json")
    (bundle / "config.toml").write_text(cfg_text, encoding="utf-8")

    data_dir.mkdir(parents=True)
    original_dns_backup = b'[{"index":1,"alias":"Eth","family":"ipv4","dhcp":false,"servers":["8.8.8.8"]}]'
    (data_dir / "dns_backup.json").write_bytes(original_dns_backup)

    class _FailingSecretStore(FakeSecretStore):
        def __init__(self) -> None:
            super().__init__()
            self.fail_save = True

        def save(self, name: str, value: bytes) -> None:
            if self.fail_save:
                raise SecretStoreError("secret_write_failed")
            super().save(name, value)

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    secrets = _FailingSecretStore()
    host = _StartingHost(elevated=True, accounts={"kid": "standard"})

    # First run: secret_store.save fails -> config.toml must NOT be written, backup untouched.
    first = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        secret_store=secrets,
        sleep=lambda _s: None,
    )
    assert first.exit_code == 1
    assert first.result_code == "bundle_seal_failed"
    assert not (data_dir / "config.toml").exists()
    assert (data_dir / "dns_backup.json").read_bytes() == original_dns_backup

    # Second run: secret_store succeeds -> provisions completely, reserved CA name used.
    secrets.fail_save = False
    second = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        bundle_dir=bundle,
        secret_store=secrets,
        sleep=lambda _s: None,
    )
    assert second.exit_code == 0
    assert second.result_code == "ok"
    assert secrets.load("refresh_token") == b"recovered-token-123"
    assert (data_dir / "config.toml").is_file()
    assert (data_dir / "ogk-ca.pem").is_file()
    assert (data_dir / "dns_backup.json").read_bytes() == original_dns_backup


def test_t060_apply_rerun_succeeds_under_locked_secrets_failure_model(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """Item 4 fake-host model: re-run apply unlocks SYSTEM-only secrets before traversing and re-locks it."""
    import pytest

    install_dir = tmp_path / "Program Files" / "OGK"
    data_dir = tmp_path / "ProgramData" / "OGK"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")

    class _StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    host = _StartingHost(elevated=True, accounts={"kid": "standard"})
    host.lock_secrets_dir(secrets_dir)

    # Directly removing a tree with locked secrets raises PermissionError under the failure model.
    with pytest.raises(PermissionError):
        host.remove_tree_safe(data_dir)

    secrets = FakeSecretStore()
    secrets.save("refresh_token", b"existing-token")
    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=install_dir,
        data_dir=data_dir,
        secret_store=secrets,
        sleep=lambda _s: None,
    )
    assert result.exit_code == 0
    assert secrets_dir in host.locked_dirs


def _apply(host: FakeSetupHost, tmp_path: Path, **kwargs: object):  # type: ignore[no-untyped-def]
    return run_apply(
        host=host,
        child_account="kid",
        install_dir=tmp_path / "Program Files" / "OGK",
        data_dir=tmp_path / "ProgramData" / "OGK",
        secret_store=kwargs.pop("secret_store", FakeSecretStore()),  # type: ignore[arg-type]
        sleep=lambda _s: None,
        **kwargs,  # type: ignore[arg-type]
    )


def test_t060_apply_refuses_a_service_that_is_not_ours_and_changes_nothing(tmp_path: Path) -> None:
    """`preflight` ran earlier, but the check is repeated here: a foreign `OGKService` must never be rebound."""
    from ogk_agent.platform.setup_ports import ServiceInfo

    foreign = ServiceInfo(exists=True, bin_path=r"C:\evil\x.exe", state="RUNNING", pid=9)
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"}, service=foreign)

    result = _apply(host, tmp_path)

    assert (result.exit_code, result.result_code) == (1, "service_conflict")
    names = [call[0] for call in host.calls]
    assert "install_or_update_service" not in names
    assert "harden_data_dir" not in names


def test_t060_apply_reprovision_without_a_bundle_is_refused_before_any_change(tmp_path: Path) -> None:
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})

    result = _apply(host, tmp_path, reprovision=True)

    assert (result.exit_code, result.result_code) == (1, "bundle_required")
    assert result.params == {"code": "bundle_required"}
    assert [call[0] for call in host.calls if call[0] == "harden_data_dir"] == []


def test_t060_apply_a_damaged_sealed_token_is_repaired_by_the_bundle(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """An upgrade with a bundle repairs a missing token; a token that cannot even be read counts as missing."""
    from ogk_agent.platform.ports import SecretStoreError

    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")
    _write_healthy_status(data_dir)

    class DamagedStore(FakeSecretStore):
        damaged = True

        def load(self, name: str) -> bytes | None:
            if self.damaged:
                raise SecretStoreError("secret_decrypt_failed")
            return super().load(name)

        def save(self, name: str, value: bytes) -> None:
            self.damaged = False  # writing a new sealed value replaces the damaged one
            super().save(name, value)

    class StartingHost(FakeSetupHost):
        def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
            super().start_service(name, timeout_sec=timeout_sec)
            _write_healthy_status(data_dir)

    store = DamagedStore()
    host = StartingHost(elevated=True, accounts={"kid": "standard"}, hide_fast_user_switching=dword_value(1))

    result = _apply(host, tmp_path, bundle_dir=make_bundle(refresh_token="repaired-token"), secret_store=store)

    assert (result.exit_code, result.result_code) == (0, "ok")
    assert store.load("refresh_token") == b"repaired-token"


def test_t060_apply_checks_the_registry_value_before_it_registers_the_service(tmp_path: Path) -> None:
    """A `HideFastUserSwitching` of a type OGK cannot restore must stop apply before the service exists."""
    odd = RegistryValue(exists=True, reg_type=11, data=1)  # REG_QWORD
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"}, hide_fast_user_switching=odd)

    result = _apply(host, tmp_path)

    assert result.exit_code == 1
    assert host.service.exists is False
    assert "install_or_update_service" not in [call[0] for call in host.calls]
