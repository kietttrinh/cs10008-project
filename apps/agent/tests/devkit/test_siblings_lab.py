"""siblings_lab: the parent's side of the "several children" demo.

Owner: SV-Client · Task: T-060, T-084
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from devkit.dev_server import DevServerState, create_app
from devkit.siblings_lab import LabError, SiblingsLab, load_lab
from fastapi.testclient import TestClient


@pytest.fixture
def work(tmp_path: Path) -> Path:
    (tmp_path / "env.json").write_text(json.dumps({"OGK_PUBLIC_ORIGIN": "https://127.0.0.1:8443"}), encoding="utf-8")
    return tmp_path


@pytest.fixture
def state(work: Path) -> DevServerState:
    return DevServerState(admin_token=load_lab(work)["token"])


@pytest.fixture
def lab(work: Path, state: DevServerState) -> SiblingsLab:
    return SiblingsLab(TestClient(create_app(state)), work)


def test_f4_1_each_child_gets_an_own_policy_and_version(lab: SiblingsLab, state: DevServerState, work: Path) -> None:
    lab.policy("An", 60, ["blocked-1.example"])
    lab.policy("An", 45, [])
    lab.policy("Minh", 90, [])
    versions = {str(child): version for child, version in state.policy_versions.items()}
    children = load_lab(work)["children"]
    assert versions == {children["An"]["id"]: 2, children["Minh"]["id"]: 1}


def test_the_two_codes_are_for_different_steps(lab: SiblingsLab) -> None:
    assert "PAIR this PC with An" in lab.code("An")
    assert "ADD Minh to this PC" in lab.add_code("Minh")


def test_an_unknown_child_and_an_unprepared_folder_are_refused(lab: SiblingsLab, tmp_path: Path) -> None:
    with pytest.raises(LabError, match="known are An, Minh"):
        lab.code("Lan")
    with pytest.raises(LabError, match="not prepared"):
        load_lab(tmp_path / "missing")


def test_a_command_reaches_the_pc_that_was_paired_again(lab: SiblingsLab, state: DevServerState, work: Path) -> None:
    child = uuid.UUID(load_lab(work)["children"]["An"]["id"])
    old, new = uuid.uuid4(), uuid.uuid4()
    for device in (old, new):
        state.register_device(device, child)
    state.devices[old].revoked = True
    assert "sent lock for An" in lab.send("An", "lock", None)
    assert state.devices[new].pending_commands and not state.devices[old].pending_commands
