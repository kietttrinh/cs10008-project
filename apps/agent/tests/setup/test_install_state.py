"""TDD tests for `install_state.json` model (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from ogk_agent.platform.setup_ports import REG_DWORD, REG_SZ, RegistryValue
from ogk_agent.setup.install_state import (
    InstallStateError,
    SavedRegValue,
    load_install_state,
    save_install_state_if_absent,
)


def test_t060_install_state_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    saved = SavedRegValue.from_registry(RegistryValue(exists=True, reg_type=REG_DWORD, data=0))
    assert save_install_state_if_absent(path, saved) is True
    loaded = load_install_state(path)
    assert loaded is not None
    assert loaded.hide_fast_user_switching == saved
    assert loaded.hide_fast_user_switching.to_registry() == RegistryValue(exists=True, reg_type=REG_DWORD, data=0)


def test_t060_install_state_round_trip_absent_value(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    absent = SavedRegValue.from_registry(RegistryValue(exists=False))
    assert save_install_state_if_absent(path, absent) is True
    loaded = load_install_state(path)
    assert loaded is not None
    assert loaded.hide_fast_user_switching.existed is False
    assert loaded.hide_fast_user_switching.to_registry() == RegistryValue(exists=False)


def test_t060_install_state_save_if_absent_does_not_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    original = SavedRegValue.from_registry(RegistryValue(exists=True, reg_type=REG_DWORD, data=0))
    ogk_value = SavedRegValue.from_registry(RegistryValue(exists=True, reg_type=REG_DWORD, data=1))
    assert save_install_state_if_absent(path, original) is True
    assert save_install_state_if_absent(path, ogk_value) is False
    loaded = load_install_state(path)
    assert loaded is not None
    assert loaded.hide_fast_user_switching == original


def test_t060_install_state_missing_file_returns_none(tmp_path: Path) -> None:
    assert load_install_state(tmp_path / "install_state.json") is None


def test_t060_install_state_rejects_unknown_type(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    payload = {"hide_fast_user_switching": {"existed": True, "reg_type": "REG_BINARY", "data": "0102"}}
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(InstallStateError) as exc:
        load_install_state(path)
    assert exc.value.code == "install_state_unknown_type"


def test_t060_install_state_rejects_corrupt_json(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(InstallStateError) as exc:
        load_install_state(path)
    assert exc.value.code == "install_state_corrupt"


def test_t060_install_state_rejects_unknown_reg_type_int() -> None:
    with pytest.raises(InstallStateError) as exc:
        SavedRegValue.from_registry(RegistryValue(exists=True, reg_type=99, data=1))
    assert exc.value.code == "install_state_unknown_type"


def test_t060_install_state_supports_reg_sz(tmp_path: Path) -> None:
    path = tmp_path / "install_state.json"
    val = SavedRegValue.from_registry(RegistryValue(exists=True, reg_type=REG_SZ, data="custom"))
    assert save_install_state_if_absent(path, val) is True
    loaded = load_install_state(path)
    assert loaded is not None
    assert loaded.hide_fast_user_switching.to_registry() == RegistryValue(exists=True, reg_type=REG_SZ, data="custom")
