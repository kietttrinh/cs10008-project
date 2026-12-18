"""Validate and apply an operator provisioning bundle during `setup preflight` / `setup apply`.

A provisioning bundle is the folder produced by `devkit/provision.py` (or prepared
for the target PC):
- `config.toml` (validated by `load_config`)
- `keys.json` (validated by `load_pinned_keys`)
- `secrets/refresh_token` or `refresh_token` (plain UTF-8 token to seal into DPAPI)
- optional `ca.pem` (or the CA file referenced by `ca_file` inside the bundle)

During `setup apply`, the refresh token is sealed with the target machine's
`SecretStore` (DPAPI local-machine scope on Windows) and no plaintext copy is
left behind in `ProgramData\\OGK`.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from ogk_agent.platform.ports import SecretStore, SecretStoreError
from ogk_agent.service.config import ConfigError, load_config
from ogk_agent.store.pinned_keys import PinnedKeysError, load_pinned_keys

_REFRESH_KEY = "refresh_token"
RESERVED_CA_FILENAME = "ogk-ca.pem"
_MAX_TOKEN_BYTES = 4096
_CA_LINE_RE = re.compile(r"^ca_file\s*=.*$", re.MULTILINE)


class BundleError(ValueError):
    """Raised when a provisioning bundle is incomplete or fails validation.

    Carries only a fixed code so no secret or file path leaks into logs.

    Owner: SV-Client · Task: T-060
    """

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ValidatedBundle:
    """Verified paths and refresh token bytes from a provisioning folder.

    Owner: SV-Client · Task: T-060
    """

    config_path: Path
    keys_path: Path
    ca_path: Path | None
    refresh_token: bytes


def _find_refresh_token_file(bundle_dir: Path) -> Path | None:
    """Accept either `<bundle>/secrets/refresh_token` (devkit layout) or `<bundle>/refresh_token`."""
    for candidate in (bundle_dir / "secrets" / "refresh_token", bundle_dir / "refresh_token"):
        if candidate.is_file():
            return candidate
    return None


def _read_refresh_token(path: Path) -> bytes:
    """Read and validate the plaintext refresh token without echoing its contents."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise BundleError("bundle_token_unreadable") from exc
    token = raw.strip()
    if not token or len(token) > _MAX_TOKEN_BYTES:
        raise BundleError("bundle_token_invalid")
    try:
        token.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleError("bundle_token_invalid") from exc
    return token


def _resolve_ca_file(bundle_dir: Path, ca_file_value: str | None) -> Path | None:
    """Locate the CA certificate file when `config.toml` specifies `ca_file`."""
    if ca_file_value is None:
        return None
    # Prefer a CA file shipped inside the bundle folder (matching by filename or `ca.pem`).
    by_name = bundle_dir / Path(ca_file_value).name
    if by_name.is_file():
        return by_name
    fallback = bundle_dir / "ca.pem"
    if fallback.is_file():
        return fallback
    direct = Path(ca_file_value)
    if direct.is_file():
        return direct
    raise BundleError("bundle_missing_ca")


def validate_bundle(bundle_dir: Path) -> ValidatedBundle:
    """Check that `bundle_dir` contains valid config, pinned keys, CA (if used) and refresh token.

    Changes nothing on disk; safe to call during `setup preflight`.

    Owner: SV-Client · Task: T-060
    """
    if not bundle_dir.is_dir():
        raise BundleError("bundle_not_found")
    config_path = bundle_dir / "config.toml"
    if not config_path.is_file():
        raise BundleError("bundle_missing_config")
    keys_path = bundle_dir / "keys.json"
    if not keys_path.is_file():
        raise BundleError("bundle_missing_keys")
    token_path = _find_refresh_token_file(bundle_dir)
    if token_path is None:
        raise BundleError("bundle_missing_token")
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        raise BundleError("bundle_invalid_config") from exc
    try:
        load_pinned_keys(keys_path)
    except PinnedKeysError as exc:
        raise BundleError("bundle_invalid_keys") from exc
    ca_path = _resolve_ca_file(bundle_dir, config.ca_file)
    token = _read_refresh_token(token_path)
    return ValidatedBundle(config_path=config_path, keys_path=keys_path, ca_path=ca_path, refresh_token=token)


def apply_bundle(bundle: ValidatedBundle, *, data_dir: Path, secret_store: SecretStore) -> None:
    """Copy config, keys and CA into `data_dir`, seal the refresh token, and remove any plain copy.

    The caller must have already hardened `data_dir` before calling this function,
    and must lock `data_dir / "secrets"` to SYSTEM-only afterwards.

    Owner: SV-Client · Task: T-060
    """
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)

    dest_ca: Path | None = None
    if bundle.ca_path is not None:
        # Copy to a fixed reserved filename so a bundle CA can never overwrite a backup file.
        dest_ca = data_dir / RESERVED_CA_FILENAME
        shutil.copyfile(bundle.ca_path, dest_ca)

    config_text = bundle.config_path.read_text(encoding="utf-8")
    if dest_ca is not None:
        # Point `ca_file` at the installed copy inside ProgramData\OGK so removing the
        # temporary provisioning folder does not break TLS later.
        replacement = f"ca_file = {json.dumps(str(dest_ca.resolve()))}"
        config_text = _CA_LINE_RE.sub(lambda _match: replacement, config_text, count=1)

    shutil.copyfile(bundle.keys_path, data_dir / "keys.json")
    try:
        secret_store.save(_REFRESH_KEY, bundle.refresh_token)
    except SecretStoreError as exc:
        raise BundleError("bundle_seal_failed") from exc

    # Ensure no plaintext token file remains in `data_dir` or `data_dir/secrets`.
    for leftover in (data_dir / "refresh_token", secrets_dir / "refresh_token"):
        leftover.unlink(missing_ok=True)

    # Write `config.toml` LAST so an interrupted provisioning leaves the install fresh for retry.
    (data_dir / "config.toml").write_text(config_text, encoding="utf-8")
