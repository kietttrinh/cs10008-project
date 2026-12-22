"""Persistent model for `ProgramData\\OGK\\install_state.json`.

Stores the pre-install value (or absence) of `HideFastUserSwitching` so uninstall
can restore the exact machine state that existed before OGK was installed.

Rules (spec §2.2 step 11 and §2.4 step 3):
- Save ONLY if `install_state.json` does not exist yet (a re-run or upgrade must
  never overwrite the original value with OGK's own `1`).
- Restore ONLY if the current registry value is still OGK's `1` (`REG_DWORD`).
- A corrupt or unknown-type file raises `InstallStateError`; uninstall reports it
  and never deletes an unknown registry value.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ogk_agent.platform.setup_ports import REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegistryValue
from ogk_agent.store.atomic import replace_with_retry

INSTALL_STATE_FILENAME = "install_state.json"
_MAX_STATE_BYTES = 16 * 1024

_INT_TO_TYPE: dict[int, str] = {
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_DWORD: "REG_DWORD",
}
_TYPE_TO_INT: dict[str, int] = {name: code for code, name in _INT_TO_TYPE.items()}


class InstallStateError(ValueError):
    """Raised when `install_state.json` cannot be read or fails schema validation.

    Carries only a fixed code so no file path or raw value leaks into logs.

    Owner: SV-Client · Task: T-060
    """

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class SavedRegValue:
    """Typed representation of a Windows registry value or its absence.

    Owner: SV-Client · Task: T-060
    """

    existed: bool
    reg_type: str | None = None
    data: int | str | None = None

    @classmethod
    def from_registry(cls, value: RegistryValue) -> SavedRegValue:
        """Convert a `RegistryValue` read from Windows into a serializable model."""
        if not value.exists:
            return cls(existed=False)
        if value.reg_type not in _INT_TO_TYPE:
            raise InstallStateError("install_state_unknown_type")
        type_name = _INT_TO_TYPE[value.reg_type]
        _validate_data_for_type(type_name, value.data)
        return cls(existed=True, reg_type=type_name, data=value.data)

    def to_registry(self) -> RegistryValue:
        """Convert back to a `RegistryValue` ready to pass to `SetupHost`."""
        if not self.existed:
            return RegistryValue(exists=False)
        if self.reg_type not in _TYPE_TO_INT:
            raise InstallStateError("install_state_unknown_type")
        return RegistryValue(exists=True, reg_type=_TYPE_TO_INT[self.reg_type], data=self.data)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain JSON-compatible dictionary."""
        if not self.existed:
            return {"existed": False}
        return {"existed": True, "reg_type": self.reg_type, "data": self.data}

    @classmethod
    def from_dict(cls, raw: object) -> SavedRegValue:
        """Validate and deserialize a dictionary loaded from JSON."""
        if not isinstance(raw, dict) or not isinstance(raw.get("existed"), bool):
            raise InstallStateError("install_state_invalid")
        if not raw["existed"]:
            if set(raw.keys()) != {"existed"}:
                raise InstallStateError("install_state_invalid")
            return cls(existed=False)
        if set(raw.keys()) != {"existed", "reg_type", "data"}:
            raise InstallStateError("install_state_invalid")
        reg_type = raw["reg_type"]
        if not isinstance(reg_type, str) or reg_type not in _TYPE_TO_INT:
            raise InstallStateError("install_state_unknown_type")
        data = raw["data"]
        _validate_data_for_type(reg_type, data)
        return cls(existed=True, reg_type=reg_type, data=data)


@dataclass(frozen=True, slots=True)
class InstallState:
    """Whole `install_state.json` document.

    Owner: SV-Client · Task: T-060
    """

    hide_fast_user_switching: SavedRegValue


def _validate_data_for_type(reg_type: str, data: object) -> None:
    """Ensure the stored value matches its declared Windows registry type."""
    if reg_type == "REG_DWORD":
        # Reject bool explicitly because bool is a subclass of int in Python.
        if isinstance(data, bool) or not isinstance(data, int) or not 0 <= data <= 0xFFFFFFFF:
            raise InstallStateError("install_state_invalid")
        return
    if not isinstance(data, str):
        raise InstallStateError("install_state_invalid")


def load_install_state(path: Path) -> InstallState | None:
    """Load and validate `install_state.json`; return None if the file is missing.

    Owner: SV-Client · Task: T-060
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise InstallStateError("install_state_unreadable") from exc
    if len(raw) > _MAX_STATE_BYTES:
        raise InstallStateError("install_state_unreadable")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise InstallStateError("install_state_corrupt") from exc
    if not isinstance(parsed, dict) or set(parsed.keys()) != {"hide_fast_user_switching"}:
        raise InstallStateError("install_state_invalid")
    saved = SavedRegValue.from_dict(parsed["hide_fast_user_switching"])
    return InstallState(hide_fast_user_switching=saved)


def save_install_state_if_absent(path: Path, value: SavedRegValue) -> bool:
    """Write `install_state.json` atomically ONLY if it does not exist yet.

    Returns True when a new file was written, False when an existing state file
    was kept untouched. If an existing file is corrupt, raises `InstallStateError`
    instead of silently overwriting it.

    Owner: SV-Client · Task: T-060
    """
    if path.exists():
        # Verify the existing file is valid rather than silently ignoring corruption.
        load_install_state(path)
        return False
    payload = {"hide_fast_user_switching": value.to_dict()}
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(path, encoded)
    return True


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Write via a sibling temp file, fsync, and replace so crashes leave no half file."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".install-state-", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
