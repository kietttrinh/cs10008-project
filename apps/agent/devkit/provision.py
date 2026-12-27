"""Provision a local agent data folder for the development server.

How device registration works:
1. If `--state` already exists, `provision_device` loads it so the existing Ed25519 signing
   key (`kid` + private key) and any previously provisioned devices are preserved. Otherwise
   it creates a fresh `DevServerState` with a new Ed25519 key pair.
2. It registers `(device_id, child_id)` in that state, generating a random initial refresh
   token, and writes the updated JSON state back to `--state`.
3. It writes `config.toml`, `keys.json` (matching `ogk_agent.store.pinned_keys`), and stores
   the refresh token through the injected `SecretStore`. The Windows CLI uses DPAPI.
   Elsewhere the default is a plain file under `<data_dir>/secrets/refresh_token`.
4. Starting `devkit/dev_server.py --state <state_file>` loads the same signing key and
   device table, so the server accepts the refresh token and signs policies/commands with
   the key pinned in `keys.json`.

Owner: SV-Client · Tasks: T-014, T-045
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

from ogk_agent.platform.ports import SecretStore, check_secret_name
from ogk_agent.store.pinned_keys import dump_public_key

from devkit.dev_server import DevServerState

_REFRESH_KEY = "refresh_token"
LockMode = Literal["windows", "overlay"]  # the values `service/config.py` accepts


class DevFileSecretStore:
    """Plain-file `SecretStore` for local development only (never for production).

    Owner: SV-Client · Tasks: T-014, T-045
    """

    def __init__(self, secrets_dir: Path) -> None:
        self._dir = secrets_dir

    def load(self, name: str) -> bytes | None:
        path = self._dir / check_secret_name(name)
        return path.read_bytes() if path.is_file() else None

    def save(self, name: str, value: bytes) -> None:
        # Warn clearly without ever printing the secret value itself.
        print("WARNING: writing secret to plain file (development only, never use in production).", file=sys.stderr)
        path = self._dir / check_secret_name(name)
        self._dir.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(value))
        if os.name != "nt":
            path.chmod(0o600)

    def delete(self, name: str) -> None:
        path = self._dir / check_secret_name(name)
        if path.exists():
            path.unlink()


@dataclass(frozen=True, slots=True)
class ProvisionResult:
    """Summary of files and identifiers created by `provision_device`.

    Owner: SV-Client · Tasks: T-014, T-045
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    kid: str
    config_path: Path
    keys_path: Path
    state_file: Path


def _format_config_toml(
    *,
    server_url: str,
    device_id: uuid.UUID,
    child_id: uuid.UUID,
    ca_file: Path,
    spki_pins: Sequence[str],
    lock_mode: LockMode | None = None,
) -> str:
    """Render `config.toml` using JSON string escaping (valid TOML basic strings)."""
    pins_toml = ", ".join(json.dumps(pin) for pin in spki_pins)
    lines = [
        f"server_url = {json.dumps(server_url)}",
        f"device_id = {json.dumps(str(device_id))}",
        f"child_id = {json.dumps(str(child_id))}",
        f"ca_file = {json.dumps(str(ca_file.absolute()))}",
        f"spki_pins = [{pins_toml}]",
    ]
    if lock_mode is not None:
        lines.append(f"lock_mode = {json.dumps(lock_mode)}")
    return "\n".join(lines) + "\n"


def _write_pinned_keys(path: Path, state: DevServerState) -> None:
    """Write `keys.json` in the exact schema expected by `ogk_agent.store.pinned_keys`."""
    payload = {"keys": [{"kid": state.kid, "public_key": dump_public_key(state.signing_key.public_key())}]}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def provision_device(
    *,
    data_dir: Path,
    state_file: Path,
    server_url: str,
    ca_file: Path,
    spki_pins: Sequence[str],
    device_id: uuid.UUID | None = None,
    child_id: uuid.UUID | None = None,
    secret_store: SecretStore | None = None,
    lock_mode: LockMode | None = None,
) -> ProvisionResult:
    """Create agent config, pinned keys, and refresh secret, and register the device."""
    state = DevServerState.load_from_file(state_file) if state_file.exists() else DevServerState()
    resolved_device, resolved_child = device_id or uuid.uuid4(), child_id or uuid.uuid4()
    _, refresh_value = state.register_device(resolved_device, resolved_child)
    state.save_to_file(state_file)

    data_dir.mkdir(parents=True, exist_ok=True)
    config_path, keys_path = data_dir / "config.toml", data_dir / "keys.json"
    toml_text = _format_config_toml(
        server_url=server_url,
        device_id=resolved_device,
        child_id=resolved_child,
        ca_file=ca_file,
        spki_pins=spki_pins,
        lock_mode=lock_mode,
    )
    config_path.write_text(toml_text, encoding="utf-8")
    _write_pinned_keys(keys_path, state)

    store: SecretStore = secret_store if secret_store is not None else DevFileSecretStore(data_dir / "secrets")
    store.save(_REFRESH_KEY, refresh_value.encode("utf-8"))
    return ProvisionResult(
        device_id=resolved_device,
        child_id=resolved_child,
        kid=state.kid,
        config_path=config_path,
        keys_path=keys_path,
        state_file=state_file,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for `provision`."""
    parser = argparse.ArgumentParser(description="Provision an agent data folder for the OGK dev server.")
    parser.add_argument("--data-dir", required=True, type=Path, help="Agent data folder to populate.")
    parser.add_argument("--state", required=True, type=Path, help="Dev server state JSON file to update.")
    parser.add_argument("--server-url", default="https://127.0.0.1:8443", help="HTTPS URL of the dev server.")
    parser.add_argument("--ca-file", required=True, type=Path, help="Path to ca.pem from make_dev_ca.py.")
    parser.add_argument("--pin-file", required=True, type=Path, help="Path to pin.txt from make_dev_ca.py.")
    parser.add_argument("--device-id", type=uuid.UUID, default=None, help="Optional fixed device UUID.")
    parser.add_argument("--child-id", type=uuid.UUID, default=None, help="Optional fixed child UUID.")
    parser.add_argument(
        "--lock-mode",
        choices=get_args(LockMode),
        default=None,
        help=(
            "How this PC locks: `windows` (the default when omitted) locks the Windows session; `overlay` shows the "
            "OGK lock screen and needs a tray that has it, otherwise the PC would not lock at all."
        ),
    )
    parser.add_argument(
        "--for-installer",
        action="store_true",
        help=(
            "Make a bundle for OGK-Setup.exe: always write the refresh token as a PLAIN file named "
            "`refresh_token` in --data-dir, on any OS (a Windows DPAPI blob cannot be opened on another PC). "
            "The installer seals it on the target PC. The bundle holds a live secret: move it over a private "
            "channel only, and delete it after the install."
        ),
    )
    return parser


_BUNDLE_FILE_NAMES = frozenset({"config.toml", "keys.json", "refresh_token"})


def _copy_ca_into_bundle(ca_file: Path, bundle_dir: Path) -> None:
    """Put the CA into an installer bundle under its own file name, so the target PC finds it there.

    `config.toml` names the CA by this machine's absolute path, which means nothing on the target PC; the installer
    looks inside the bundle by file name. A CA already in the bundle is left alone, and a name that would clash with
    another bundle file becomes `ca.pem` (the installer also tries that name).
    """
    name = "ca.pem" if ca_file.name in _BUNDLE_FILE_NAMES else ca_file.name
    target = bundle_dir / name
    if target.exists() and target.samefile(ca_file):
        return
    shutil.copyfile(ca_file, target)


def main(argv: Sequence[str] | None = None, *, platform: str = sys.platform) -> int:
    """CLI entry point for provisioning a development agent."""
    args = build_parser().parse_args(argv)
    pin = args.pin_file.read_text(encoding="utf-8").strip()
    store: SecretStore | None = None
    if args.for_installer:
        # The plain file `<data-dir>/refresh_token` is what `setup apply` reads; sealing happens on the target PC.
        store = DevFileSecretStore(args.data_dir)
    elif platform == "win32":
        from ogk_agent.platform.windows.secrets import DpapiSecretStore

        store = DpapiSecretStore(args.data_dir / "secrets")
    result = provision_device(
        data_dir=args.data_dir,
        state_file=args.state,
        server_url=args.server_url,
        ca_file=args.ca_file,
        spki_pins=[pin],
        device_id=args.device_id,
        child_id=args.child_id,
        secret_store=store,
        lock_mode=args.lock_mode,
    )
    if args.for_installer:
        _copy_ca_into_bundle(args.ca_file, args.data_dir)
    print(f"Provisioned device {result.device_id} (child {result.child_id}, kid {result.kid}) in {args.data_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
