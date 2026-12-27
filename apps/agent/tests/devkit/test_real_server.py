"""real_server: the short commands around the real server.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
from devkit import real_server
from devkit.real_server import KEY_NAMES, Lab, prepare, uvicorn_args

CHILD = "00000000-0000-4000-8000-0000000000c1"
OLD, NEW = "00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000d2"


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Lab:
    calls: list[tuple[str, ...]] = []

    def python(self: Lab, *args: str, cwd: Path = tmp_path, capture: bool = True) -> str:
        calls.append(args)
        if args[-1] == "list-devices":
            return f"{NEW}  active  2026-12-26T10:00:00\n{OLD}  active  2026-12-20T10:00:00\n"
        return f"Pairing code: ABCD-2345   (child {CHILD}, valid 10 minutes, single use)\n"

    monkeypatch.setattr(Lab, "python", python)
    monkeypatch.setattr(Lab, "calls", calls, raising=False)
    return prepare(tmp_path / "work", 8443)


def test_prepare_makes_different_keys_and_a_connection_folder_without_secrets(lab: Lab) -> None:
    keys = {(lab.work / "keys" / f"{name}.key").read_bytes() for name in KEY_NAMES}
    assert len(keys) == len(KEY_NAMES) and all(len(key) == 32 for key in keys)
    connection = lab.work / "connection"
    assert {path.name for path in connection.iterdir()} == {"config.toml", "ca.pem"}
    config = tomllib.loads((connection / "config.toml").read_text(encoding="utf-8"))
    assert set(config) == {"server_url", "ca_file", "spki_pins"}  # exactly what `setup pair` accepts
    assert config["server_url"] == lab.env["OGK_PUBLIC_ORIGIN"]


def test_prepare_never_replaces_the_keys_of_a_paired_pc(lab: Lab) -> None:
    before = (lab.work / "keys" / "policy.key").read_bytes()
    with pytest.raises(SystemExit, match="already prepared"):
        prepare(lab.work, 8443)
    assert (lab.work / "keys" / "policy.key").read_bytes() == before


def test_a_code_is_made_for_the_named_child_only(lab: Lab) -> None:
    assert "ABCD-2345" in lab.code("An")
    assert lab.calls[-1] == ("tools/dev_enroll_code.py", "--child", CHILD)  # type: ignore[attr-defined]
    with pytest.raises(SystemExit, match="unknown child Minh"):
        lab.code("Minh")


def test_the_console_knows_the_children_and_the_newest_pc(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(real_server.parent_console, "main", lambda argv: seen.append(argv) or 0)
    monkeypatch.setenv(real_server.parent_console.PASSWORD_VARIABLE, "")
    assert lab.console(["report", "An"]) == 0
    assert seen[0][-3:] == [f"PC={NEW}", "report", "An"]
    assert str(lab.names_file) in seen[0]


def test_the_server_listens_on_this_pc_only_and_with_one_worker(tmp_path: Path) -> None:
    line = " ".join(uvicorn_args(tmp_path, 8443))
    assert "--host 127.0.0.1" in line and "--workers 1" in line and "--ssl-certfile" in line


def test_the_password_is_random_and_stays_in_the_work_folder(lab: Lab, capsys: pytest.CaptureFixture[str]) -> None:
    password = json.loads((lab.work / "env.json").read_text(encoding="utf-8"))["OGK_DEMO_PASSWORD"]
    assert len(password) >= 20 and password not in capsys.readouterr().out
