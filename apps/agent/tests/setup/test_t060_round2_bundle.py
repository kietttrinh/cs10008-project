"""T-060 review round 2: bundles made on another machine, the atomic config write and `--for-installer`.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import base64
import json
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest
from devkit import provision
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.service.status import StatusWriter
from ogk_agent.setup.apply import run_apply
from ogk_agent.setup.bundle import BundleError, _resolve_ca_file, apply_bundle, validate_bundle
from ogk_agent.store.pinned_keys import load_pinned_keys

_WINDOWS_DATA_DIR = PureWindowsPath(r"C:\ProgramData\OGK")


def _set_ca_file(bundle: Path, value: str, *, ca_name: str) -> None:
    """Make `bundle` look as if another machine produced it: foreign `ca_file` text, CA under `ca_name`."""
    (bundle / "ca.pem").rename(bundle / ca_name)
    config = bundle / "config.toml"
    lines = [
        f"ca_file = {json.dumps(value)}" if line.startswith("ca_file") else line
        for line in config.read_text(encoding="utf-8").splitlines()
    ]
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_healthy_status(data_dir: Path) -> None:
    StatusWriter(data_dir / "status.json").write(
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
        updated_at=datetime(2026, 12, 19, 10, 0, tzinfo=UTC),
    )


class _StartingHost(FakeSetupHost):
    """A host whose service publishes a healthy `status.json` as soon as it starts."""

    def __init__(self, data_dir: Path) -> None:
        super().__init__(elevated=True, accounts={"kid": "standard"})
        self._data_dir = data_dir

    def start_service(self, name: str, *, timeout_sec: float = 30.0) -> None:
        super().start_service(name, timeout_sec=timeout_sec)
        _write_healthy_status(self._data_dir)


def _apply(
    host: FakeSetupHost, data_dir: Path, bundle: Path | None, store: FakeSecretStore, *, reprovision: bool = False
) -> tuple[int, str]:
    result = run_apply(
        host=host,
        child_account="kid",
        install_dir=data_dir.parent / "Program Files" / "OGK",
        data_dir=data_dir,
        bundle_dir=bundle,
        reprovision=reprovision,
        secret_store=store,
        sleep=lambda _s: None,
    )
    return result.exit_code, result.result_code


# ------------------------------------------------------------------------ item 3: a bundle from another machine


def test_t060_posix_bundle_is_accepted_under_windows_path_rules(
    make_bundle: Callable[..., Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A macOS or Linux bundle holds `/Users/...`; Windows rules call that relative, so it must never be validated."""
    bundle = make_bundle()
    _set_ca_file(bundle, "/Users/parent/dev/lab-ca.pem", ca_name="lab-ca.pem")
    monkeypatch.setattr("ogk_agent.service.config.Path", PureWindowsPath)  # `is_absolute()` by Windows rules

    validated = validate_bundle(bundle, data_dir=_WINDOWS_DATA_DIR)

    assert validated.ca_path == bundle / "lab-ca.pem"  # found inside the bundle by file name
    final = tomllib.loads(validated.config_text)
    assert final["ca_file"] == r"C:\ProgramData\OGK\ogk-ca.pem"
    assert "/Users/parent" not in validated.config_text


def test_t060_windows_made_bundle_is_accepted_on_another_host(make_bundle: Callable[..., Path], tmp_path: Path) -> None:
    """The mirror case, runnable here: a `C:\\...` path means nothing to this host's rules either."""
    bundle = make_bundle()
    _set_ca_file(bundle, r"C:\Users\dev\ogk\lab-ca.pem", ca_name="lab-ca.pem")
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)

    validated = validate_bundle(bundle, data_dir=data_dir)
    apply_bundle(validated, data_dir=data_dir, secret_store=FakeSecretStore())

    installed = tomllib.loads((data_dir / "config.toml").read_text(encoding="utf-8"))
    assert installed["ca_file"] == str(data_dir / "ogk-ca.pem")
    assert (data_dir / "ogk-ca.pem").read_text(encoding="utf-8").startswith("-----BEGIN CERTIFICATE-----")


def test_t060_the_installed_config_is_exactly_the_validated_text(
    make_bundle: Callable[..., Path], tmp_path: Path
) -> None:
    bundle = make_bundle()
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)

    validated = validate_bundle(bundle, data_dir=data_dir)
    apply_bundle(validated, data_dir=data_dir, secret_store=FakeSecretStore())

    assert (data_dir / "config.toml").read_text(encoding="utf-8") == validated.config_text
    assert (data_dir / "keys.json").read_bytes() == (bundle / "keys.json").read_bytes()
    assert len(load_pinned_keys(data_dir / "keys.json")) == 1


def test_t060_bundle_without_any_ca_inside_is_refused(make_bundle: Callable[..., Path], tmp_path: Path) -> None:
    bundle = make_bundle(include_ca=False)
    _set_ca_file_text_only(bundle, "/Users/parent/dev/missing.pem")

    with pytest.raises(BundleError) as exc:
        validate_bundle(bundle, data_dir=tmp_path)
    assert exc.value.code == "bundle_missing_ca"


def _set_ca_file_text_only(bundle: Path, value: str) -> None:
    config = bundle / "config.toml"
    lines = [
        f"ca_file = {json.dumps(value)}" if line.startswith("ca_file") else line
        for line in config.read_text(encoding="utf-8").splitlines()
    ]
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_t060_bundle_whose_ca_line_cannot_be_rewritten_is_refused(
    make_bundle: Callable[..., Path], tmp_path: Path
) -> None:
    """A quoted key is valid TOML but the line rewrite cannot see it; installing the foreign path would be wrong."""
    bundle = make_bundle()
    config = bundle / "config.toml"
    text = config.read_text(encoding="utf-8").replace("ca_file", '"ca_file"')
    config.write_text(text, encoding="utf-8")

    with pytest.raises(BundleError) as exc:
        validate_bundle(bundle, data_dir=tmp_path)
    assert exc.value.code == "bundle_invalid_config"


# ---------------------------------------------------------- item 3: `provision.py --for-installer` (plain token file)


def _provision_args(tmp_path: Path, bundle_dir: Path, *extra: str) -> list[str]:
    ca = tmp_path / "ca.pem"
    pin = tmp_path / "pin.txt"
    ca.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
    pin.write_text(base64.b64encode(b"\x11" * 32).decode("ascii") + "\n", encoding="utf-8")
    return [
        "--data-dir",
        str(bundle_dir),
        "--state",
        str(tmp_path / "state.json"),
        "--ca-file",
        str(ca),
        "--pin-file",
        str(pin),
        *extra,
    ]


def test_t060_provision_for_installer_writes_a_plain_token_file_even_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DPAPI machine blobs cannot be opened on the target PC, so an installer bundle holds the plain token."""
    from ogk_agent.platform.windows import secrets

    def must_not_be_used(_folder: Path) -> object:
        raise AssertionError("the DPAPI store must not be used for an installer bundle")

    monkeypatch.setattr(secrets, "DpapiSecretStore", must_not_be_used)
    bundle = tmp_path / "bundle"

    code = provision.main(_provision_args(tmp_path, bundle, "--for-installer"), platform="win32")

    assert code == 0
    assert (bundle / "refresh_token").read_bytes().strip()  # a plain file at the root of the bundle
    assert not (bundle / "secrets").exists()
    (tmp_path / "ca.pem").unlink()  # the target PC does not have the provisioning machine's files
    validated = validate_bundle(bundle, data_dir=tmp_path / "ProgramData" / "OGK")  # the installer accepts it
    assert validated.refresh_token == (bundle / "refresh_token").read_bytes().strip()


def test_t060_provision_for_installer_keeps_a_ca_that_already_sits_in_the_bundle(tmp_path: Path) -> None:
    """Pointing --ca-file at a file inside --data-dir must not try to copy it onto itself."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    args = _provision_args(tmp_path, bundle, "--for-installer")
    ca = tmp_path / "ca.pem"
    (bundle / "ca.pem").write_bytes(ca.read_bytes())
    args[args.index("--ca-file") + 1] = str(bundle / "ca.pem")

    assert provision.main(args, platform="linux") == 0
    assert (bundle / "ca.pem").read_text(encoding="utf-8").startswith("-----BEGIN CERTIFICATE-----")


def test_t060_provision_help_warns_that_the_installer_bundle_holds_a_plain_token() -> None:
    help_text = " ".join(provision.build_parser().format_help().split())
    assert "--for-installer" in help_text
    assert "private channel" in help_text
    assert "delete" in help_text


# ---------------------------------------------------------------------- item 7: no bundle, no secret store access


class _ExplodingStore(FakeSecretStore):
    def load(self, name: str) -> bytes | None:
        raise AssertionError("the secret store must not be read when no bundle is given")


def test_t060_apply_without_a_bundle_never_touches_the_secret_store(tmp_path: Path) -> None:
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")

    code, result = _apply(_StartingHost(data_dir), data_dir, None, _ExplodingStore())

    assert (code, result) == (0, "ok")


def test_t060_apply_with_a_bundle_reseals_a_token_that_went_missing(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """Config present but the sealed token gone (deleted, or unreadable after a VM clone): the bundle repairs it."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")
    store = FakeSecretStore()  # empty: no sealed refresh token
    bundle = make_bundle(refresh_token="repair-token")

    code, result = _apply(_StartingHost(data_dir), data_dir, bundle, store)  # no --reprovision

    assert (code, result) == (0, "ok")
    assert store.load("refresh_token") == b"repair-token"


# ------------------------------------------------------------- item 12: atomic final write, resumable --reprovision


def _fail_config_replace(monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.setup import bundle as bundle_module

    real = bundle_module.replace_with_retry

    def replace(source: Path, destination: Path, **kwargs: object) -> None:
        if destination.name == "config.toml":
            raise OSError("power loss during the final write")
        real(source, destination, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(bundle_module, "replace_with_retry", replace)


def test_t060_interrupted_final_write_is_re_provisioned_by_the_next_plain_apply(
    tmp_path: Path, make_bundle: Callable[..., Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--reprovision` over a working install, cut during the config write: the next apply must finish the job."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    old_config = 'strategy = "degraded_safe"\n'
    (data_dir / "config.toml").write_text(old_config, encoding="utf-8")
    store = FakeSecretStore()
    store.save("refresh_token", b"old-token")
    bundle = make_bundle(refresh_token="new-token")
    host = _StartingHost(data_dir)

    with monkeypatch.context() as patch:
        _fail_config_replace(patch)
        first = _apply(host, data_dir, bundle, store, reprovision=True)
    assert first[0] == 1
    assert (data_dir / "config.toml").read_text(encoding="utf-8") == old_config  # never half written
    assert not list(data_dir.glob("*.tmp"))  # no stray temporary file

    second = _apply(host, data_dir, bundle, store)  # no --reprovision this time

    assert second == (0, "ok")
    assert store.load("refresh_token") == b"new-token"
    assert "device_id" in (data_dir / "config.toml").read_text(encoding="utf-8")
    assert not (data_dir / "provision.pending").exists()


def test_t060_pending_provisioning_without_a_bundle_stops_with_a_code(
    tmp_path: Path, make_bundle: Callable[..., Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A half-provisioned install must not start the service: without a bundle the apply fails with a clear code."""
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    (data_dir / "config.toml").write_text('strategy = "degraded_safe"\n', encoding="utf-8")
    store = FakeSecretStore()
    store.save("refresh_token", b"old-token")
    bundle = make_bundle()
    host = _StartingHost(data_dir)
    with monkeypatch.context() as patch:
        _fail_config_replace(patch)
        assert _apply(host, data_dir, bundle, store, reprovision=True)[0] == 1

    code, result = _apply(host, data_dir, None, store)

    assert (code, result) == (1, "provision_incomplete")
    assert "start_service" not in [call[0] for call in host.calls]


def test_t060_bundle_never_reads_a_ca_from_outside_the_bundle(tmp_path: Path) -> None:
    """A hostile bundle must not make the installer copy an arbitrary host file into ogk-ca.pem."""
    outside = tmp_path / "host-secret.pem"
    outside.write_text("not a CA", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    with pytest.raises(BundleError) as exc:
        _resolve_ca_file(bundle, str(outside), PurePosixPath)
    assert exc.value.code == "bundle_missing_ca"


def test_t060_bundle_ignores_a_ca_that_is_a_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "host-secret.pem"
    outside.write_text("not a CA", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "ca.pem").symlink_to(outside)
    with pytest.raises(BundleError) as exc:
        _resolve_ca_file(bundle, "ca.pem", PurePosixPath)
    assert exc.value.code == "bundle_missing_ca"


def test_t060_bundle_refuses_a_ca_name_that_escapes_the_bundle(tmp_path: Path) -> None:
    """On Windows, `bundle / "C:\\\\x\\\\y.pem"` drops `bundle`: a name that is a whole path must never be joined."""
    outside = tmp_path / "host-secret.pem"
    outside.write_text("not a CA", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()

    class WholePathName(PurePosixPath):
        @property
        def name(self) -> str:  # what PurePosixPath gives for a Windows path: the whole string
            return str(outside)

    with pytest.raises(BundleError) as exc:
        _resolve_ca_file(bundle, "ignored", WholePathName)
    assert exc.value.code == "bundle_missing_ca"
