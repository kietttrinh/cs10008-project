"""Verify the read-only setup commands used by the wizard.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

import base64
import shutil
from pathlib import Path

import pytest
from devkit.make_dev_ca import generate_dev_ca
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.platform.setup_ports import SID_SYSTEM, AccountRow, PathSecurity
from ogk_agent.setup.cli import run_setup_cli
from ogk_agent.setup.texts import bilingual_message
from ogk_agent.store.profiles import ProfileStore

_ADDRESS = "https://server.example:8443"
_MAPPED_SID = "S-1-5-21-42-1001"
_STANDARD_SID = "S-1-5-21-42-1002"


def _account_host() -> FakeSetupHost:
    """Include rows the wizard should show and rows it must skip.

    Owner: SV-Client · Task: T-116
    """
    return FakeSetupHost(
        account_rows=[
            AccountRow("zara", "Trần\t\n\x85\u2028An", 1002, False),
            AccountRow("renamed", "", 500, False),
            AccountRow("nested", "", 1003, False),
            AccountRow("mapped", "", 1001, False),
            AccountRow("disabled", "", 1004, True),
            AccountRow("builtin", "", 501, False),
            AccountRow("bad\tname", "", 1005, False),
            AccountRow("missing_sid", "", 1006, False),
            AccountRow("removed", "", 1007, False),
        ],
        accounts={
            "zara": "standard",
            "nested": "admin",
            "mapped": "standard",
            "disabled": "standard",
            "builtin": "standard",
            "bad\tname": "admin",
            "missing_sid": "standard",
        },
        account_sids={"zara": _STANDARD_SID, "mapped": _MAPPED_SID},
    )


@pytest.mark.parametrize("profile_state", ["usable", "missing", "damaged"])
def test_accounts_writes_sorted_utf8_without_private_logs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], profile_state: str
) -> None:
    """A missing or damaged profile map leaves eligible accounts selectable.

    Owner: SV-Client · Task: T-116
    """
    profiles = tmp_path / "profiles.json"
    if profile_state == "usable":
        ProfileStore(profiles).bind(_MAPPED_SID, "74f01a82-a630-4e5d-b818-c7a1aa9779c2")
    elif profile_state == "damaged":
        profiles.write_bytes(b"{")
    before = profiles.read_bytes() if profiles.exists() else None
    out = tmp_path / "account-list"
    exit_code = run_setup_cli(["accounts", "--out", str(out)], host=_account_host(), data_dir=tmp_path)

    captured = capsys.readouterr()
    assert (exit_code, captured.out.splitlines()[-1]) == (0, "RESULT ok")
    state = "mapped" if profile_state == "usable" else "standard"
    expected = f"mapped\t\t{state}\nnested\t\tadmin\nrenamed\t\tadmin\nzara\tTrầnAn\tstandard\n"
    assert out.read_bytes() == expected.encode("utf-8")
    assert (profiles.read_bytes() if profiles.exists() else None) == before
    for private_value in ("zara", "Trần", _MAPPED_SID, str(tmp_path)):
        assert private_value not in captured.out + captured.err


@pytest.mark.parametrize("problem", ["enumeration", "file_link", "folder_link", "missing_folder"])
def test_accounts_refuses_output_without_touching_other_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    """A failed refresh cannot overwrite a link target or create directories.

    Owner: SV-Client · Task: T-116
    """
    target = tmp_path / "target"
    target.write_bytes(b"keep")
    out = tmp_path / "account-list"
    host = FakeSetupHost()
    if problem == "file_link":
        out.symlink_to(target)
    elif problem == "folder_link":
        out.symlink_to(tmp_path, target_is_directory=True)
        out /= target.name
    elif problem == "missing_folder":
        out /= "missing"
    else:
        host.failures["list_accounts"] = "enumeration_failed"

    exit_code = run_setup_cli(["accounts", "--out", str(out)], host=host, data_dir=tmp_path)

    assert (exit_code, capsys.readouterr().out.splitlines()[-1]) == (1, "RESULT accounts_failed")
    assert target.read_bytes() == b"keep"
    assert len(list(tmp_path.iterdir())) == (2 if problem.endswith("_link") else 1)


def _write_connection(folder: Path) -> None:
    """Write the same three connection fields that pairing requires.

    Owner: SV-Client · Task: T-116
    """
    folder.mkdir()
    bundle = generate_dev_ca(folder.parent / "lab")
    pin = base64.b64encode(b"\x11" * 32).decode("ascii")
    config = f'server_url = "{_ADDRESS}"\nca_file = "ca.pem"\nspki_pins = ["{pin}"]\n'
    (folder / "config.toml").write_text(config, encoding="utf-8")
    shutil.copyfile(bundle.ca_pem, folder / "ca.pem")


@pytest.mark.parametrize("require_protected", [False, True])
def test_describe_connection_prints_only_server_and_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], require_protected: bool
) -> None:
    """A valid folder supplies a display address without exposing its local path.

    Owner: SV-Client · Task: T-116
    """
    folder = tmp_path / "connection"
    _write_connection(folder)
    host = FakeSetupHost()
    args = ["describe-connection", "--folder", str(folder)]
    if require_protected:
        args.append("--require-protected")

    assert run_setup_cli(args, host=host, data_dir=tmp_path) == 0

    captured = capsys.readouterr()
    assert captured.out.splitlines() == [_ADDRESS, "RESULT ok"]
    assert captured.err == ""
    checks = [("inspect_path", tmp_path), ("inspect_path", folder), ("inspect_path", folder / "config.toml")]
    assert host.calls == (checks if require_protected else [])


@pytest.mark.parametrize("problem", ["missing", "invalid", "parent_acl", "folder_acl", "config_acl", "inspect_error"])
def test_describe_connection_refuses_with_bilingual_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    """An unsafe path wins over invalid contents when protection is required.

    Owner: SV-Client · Task: T-116
    """
    folder = tmp_path / "connection"
    config = folder / "config.toml"
    host = FakeSetupHost()
    args = ["describe-connection", "--folder", str(folder)]
    expected = "bundle_invalid"
    if problem != "missing":
        folder.mkdir()
        config.write_text("invalid", encoding="utf-8")
    if problem not in {"missing", "invalid"}:
        args.append("--require-protected")
        expected = "unsafe_path"
        if problem == "inspect_error":
            host.failures["inspect_path"] = "path_inspect_failed"
        else:
            unsafe = {"parent_acl": tmp_path, "folder_acl": folder, "config_acl": config}[problem]
            host.path_security[unsafe] = PathSecurity(exists=True, owner_sid=SID_SYSTEM, non_admin_writable=True)

    assert run_setup_cli(args, host=host, data_dir=tmp_path) == 1

    captured = capsys.readouterr()
    assert captured.out.splitlines() == [*bilingual_message("installer.bundle_invalid"), f"RESULT {expected}"]
    assert captured.err == ""


@pytest.mark.parametrize("problem", ["damaged_ca", "hidden_character"])
def test_describe_connection_refuses_a_bad_ca_or_a_disguised_address(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    """Refuse on the folder page what pairing would refuse later, or what the parent could misread.

    Owner: SV-Client · Task: T-116
    """
    folder = tmp_path / "connection"
    _write_connection(folder)
    if problem == "damaged_ca":
        (folder / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    else:
        config = folder / "config.toml"
        text = config.read_text(encoding="utf-8").replace(_ADDRESS, _ADDRESS + "/\u202emoc")
        config.write_text(text, encoding="utf-8")

    assert run_setup_cli(["describe-connection", "--folder", str(folder)], host=FakeSetupHost()) == 1

    lines = capsys.readouterr().out.splitlines()
    assert lines == [*bilingual_message("installer.bundle_invalid"), "RESULT bundle_invalid"]


@pytest.mark.parametrize(
    "args",
    [
        ["accounts", "--ou", "x"],
        ["describe-connection", "--fold", "x"],
        ["describe-connection", "--folder", "x", "--require-protect"],
    ],
)
def test_wizard_query_options_cannot_be_abbreviated(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """A misspelled wizard option is a usage error.

    Owner: SV-Client · Task: T-116
    """
    assert run_setup_cli(args, host=FakeSetupHost()) == 2
    assert capsys.readouterr().out.splitlines()[-1] == "RESULT usage"


@pytest.mark.parametrize(
    ("rid", "disabled", "is_admin", "lookup_fails", "expected"),
    [
        (1001, True, False, False, "child_disabled"),
        (501, False, False, False, "child_builtin"),
        (501, True, False, False, "child_builtin"),
        (500, True, True, False, "child_is_admin"),
        (500, False, True, False, "child_is_admin"),
        (501, True, False, True, "ok"),
        (500, False, True, True, "child_is_admin"),
    ],
)
def test_preflight_checks_typed_account_and_falls_back_when_listing_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rid: int,
    disabled: bool,
    is_admin: bool,
    lookup_fails: bool,
    expected: str,
) -> None:
    """Match Windows names case-insensitively and keep the old checks as a fallback.

    Owner: SV-Client · Task: T-116
    """
    host = FakeSetupHost(
        accounts={"kid": "admin" if is_admin else "standard"},
        account_rows=[AccountRow("Kid", "", rid, disabled)],
        failures={"list_accounts": "enumeration_failed"} if lookup_fails else None,
    )

    code = run_setup_cli(
        ["preflight", "--child", "kid"],
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        install_dir=tmp_path / "program",
        data_dir=tmp_path / "data",
    )

    captured = capsys.readouterr()
    assert (code, captured.out.splitlines()[-1]) == (int(expected != "ok"), f"RESULT {expected}")
    if expected in {"child_disabled", "child_builtin"}:
        assert captured.out.splitlines()[:-1] == bilingual_message(f"installer.{expected}")
    assert "kid" not in captured.err
    assert not (tmp_path / "data").exists()
