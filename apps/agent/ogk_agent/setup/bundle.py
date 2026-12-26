"""Validate and apply an operator provisioning bundle during `setup preflight` / `setup apply`.

A provisioning bundle is the folder produced by `devkit/provision.py` (or prepared
for the target PC):
- `config.toml` (validated by `load_config`)
- `keys.json` (validated by `load_pinned_keys`)
- `secrets/refresh_token` or `refresh_token` (plain UTF-8 token to seal into DPAPI)
- optional `ca.pem` (or the CA file referenced by `ca_file` inside the bundle)

A bundle may be made on another machine (macOS, Linux or another Windows PC), so the `ca_file` path inside it is
never trusted or validated as it stands: the CA is found inside the bundle by file name, copied to the reserved
`ogk-ca.pem`, `ca_file` is rewritten to the installed absolute path, and only that final config is validated and
installed (exactly the text that was validated).

During `setup apply`, the refresh token is sealed with the target machine's
`SecretStore` (DPAPI local-machine scope on Windows) and no plaintext copy is
left behind in `ProgramData\\OGK`. A `provision.pending` marker is written first and removed last, so an
interrupted update is re-run on the next apply (the config is the last file, replaced atomically).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePath, PureWindowsPath
from uuid import UUID

from ogk_agent.platform.ports import SecretStore, SecretStoreError
from ogk_agent.service.config import ConfigError, parse_config_lenient
from ogk_agent.service.paths import PROVISION_PENDING_FILENAME as PROVISION_PENDING_FILENAME
from ogk_agent.store.atomic import replace_with_retry
from ogk_agent.store.pinned_keys import PinnedKeysError, load_pinned_keys
from ogk_agent.store.profiles import ProfileStore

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
    """Verified paths, the FINAL config text and the refresh token bytes from a provisioning folder.

    `config_text` is the config exactly as it will be installed (`ca_file` already points at the installed CA);
    it was validated with the ordinary config checks, and `apply_bundle` writes these very characters.

    Owner: SV-Client · Task: T-060
    """

    config_text: str = field(repr=False)
    keys_path: Path
    ca_path: Path | None
    refresh_token: bytes = field(repr=False)


def provisioning_pending(data_dir: Path) -> bool:
    """True when an earlier provisioning was interrupted (its marker is still in `data_dir`).

    Owner: SV-Client · Task: T-060
    """
    return (data_dir / PROVISION_PENDING_FILENAME).is_file()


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


def _bundle_ca_value(config_text: str) -> str | None:
    """The raw `ca_file` text of the bundle config, read WITHOUT validating it (it may name another machine's path)."""
    try:
        value = tomllib.loads(config_text).get("ca_file")
    except (ValueError, RecursionError) as exc:
        raise BundleError("bundle_invalid_config") from exc
    if value is None:
        return None
    if not isinstance(value, str) or "\x00" in value:
        raise BundleError("bundle_invalid_config")
    return value


def _resolve_ca_file(bundle_dir: Path, ca_file_value: str | None, flavour: type[PurePath]) -> Path | None:
    """Find the CA inside the bundle first: by the file name in `ca_file` (read with `flavour`), then `ca.pem`.

    The name is taken with Windows rules by default, which split on both `\\` and `/`, so a path written on
    macOS, Linux or Windows gives the same file name. The CA is never read from outside the bundle, and a link
    inside it is refused: otherwise a crafted bundle could copy any file of this PC into `ogk-ca.pem`.
    """
    if ca_file_value is None:
        return None
    for name in (flavour(ca_file_value).name, "ca.pem"):
        candidate = bundle_dir / name
        # A name that is itself a path (for example a Windows path read with POSIX rules) would replace or leave
        # `bundle_dir` when joined, so the file must sit directly in the bundle.
        if not name or candidate.parent != bundle_dir:
            continue
        if not candidate.is_symlink() and candidate.is_file():
            return candidate
    raise BundleError("bundle_missing_ca")


def _final_config_text(source_text: str, installed_ca: PurePath | None) -> str:
    """Point `ca_file` at the installed CA copy (JSON string escaping is valid TOML), then check the result."""
    if installed_ca is None:
        return source_text
    replacement = f"ca_file = {json.dumps(str(installed_ca))}"
    final = _CA_LINE_RE.sub(lambda _match: replacement, source_text, count=1)
    if _bundle_ca_value(final) != str(installed_ca):
        raise BundleError("bundle_invalid_config")  # the key was written in a form the line rewrite cannot see
    return final


def _check_final_config(text: str) -> None:
    """Run the ordinary config checks on the final text; any problem, DoT settings included, refuses the bundle."""
    try:
        _config, dot_error = parse_config_lenient(text.encode("utf-8"))
    except ConfigError as exc:
        raise BundleError("bundle_invalid_config") from exc
    if dot_error is not None:
        raise BundleError("bundle_invalid_config")


def validate_bundle(
    bundle_dir: Path,
    *,
    data_dir: PurePath,
    path_flavour: type[PurePath] = PureWindowsPath,
) -> ValidatedBundle:
    """Check that `bundle_dir` holds valid config, pinned keys, CA (if used) and refresh token.

    Builds the final config once: the CA is found inside the bundle, `ca_file` is rewritten to the installed copy
    (`data_dir / ogk-ca.pem`) and THAT text is validated, so a path from another machine never reaches the
    ordinary checks. `path_flavour` says how the foreign `ca_file` text is read (tests inject it).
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
        source_text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BundleError("bundle_invalid_config") from exc
    ca_path = _resolve_ca_file(bundle_dir, _bundle_ca_value(source_text), path_flavour)
    config_text = _final_config_text(source_text, None if ca_path is None else data_dir / RESERVED_CA_FILENAME)
    _check_final_config(config_text)
    try:
        load_pinned_keys(keys_path)
    except PinnedKeysError as exc:
        raise BundleError("bundle_invalid_keys") from exc
    token = _read_refresh_token(token_path)
    return ValidatedBundle(config_text=config_text, keys_path=keys_path, ca_path=ca_path, refresh_token=token)


def _write_atomic(destination: Path, data: bytes) -> None:
    """Write `data` to a flushed sibling temporary file, then replace `destination` with it in one step.

    A reader (or a restart after a power loss) sees the old file or the whole new one, never half of it. The
    temporary file sits in the same folder so the replace stays on one volume.
    """
    temporary = destination.with_name(destination.name + ".tmp")
    try:
        with temporary.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(temporary, destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


@dataclass(frozen=True, slots=True, repr=False)
class EnrollmentBundle:
    """Carry returned credentials and the local account binding until they can be installed together.

    Owner: SV-Client · Task: T-109
    """

    config_text: str
    keys: bytes
    ca_pem: bytes
    refresh_token: bytes
    agent_private_key: bytes
    sid: str
    child_id: str


def mark_provisioning_pending(data_dir: Path, *, child_id: UUID | None = None) -> None:
    """Block startup and, once the server answers, identify the child whose files may be staged."""
    contents = b"provisioning in progress\n" if child_id is None else _pending_child_line(str(child_id))
    _write_atomic(data_dir / PROVISION_PENDING_FILENAME, contents)


def _pending_child_line(child_id: str) -> bytes:
    """Use only a child ID to match a partially installed map during repair."""
    return f"child_id = {child_id}\n".encode("ascii")


def provisioning_child_matches(data_dir: Path, child_id: str) -> bool:
    """Distinguish a staged binding from an unrelated mapping on a working installation."""
    expected = _pending_child_line(child_id)
    try:
        with (data_dir / PROVISION_PENDING_FILENAME).open("rb") as stream:
            return stream.read(len(expected) + 1) == expected
    except FileNotFoundError:
        return False


def _install_credentials(bundle: ValidatedBundle | EnrollmentBundle, data_dir: Path, secret_store: SecretStore) -> None:
    """Write the trust files and seal credentials before publishing the installed identity."""
    if isinstance(bundle, EnrollmentBundle):
        ca_pem, keys = bundle.ca_pem, bundle.keys
    else:
        ca_pem = bundle.ca_path.read_bytes() if bundle.ca_path is not None else None
        keys = bundle.keys_path.read_bytes()
    if ca_pem is not None:
        _write_atomic(data_dir / RESERVED_CA_FILENAME, ca_pem)
    _write_atomic(data_dir / "keys.json", keys)
    try:
        secret_store.save(_REFRESH_KEY, bundle.refresh_token)
        if isinstance(bundle, EnrollmentBundle):
            secret_store.save("agent_private_key", bundle.agent_private_key)
            # A new token family cannot inherit uncertainty about the previous token.
            secret_store.delete("refresh_uncertain")
    except SecretStoreError:
        raise BundleError("bundle_seal_failed") from None


def apply_bundle(
    bundle: ValidatedBundle | EnrollmentBundle,
    *,
    data_dir: Path,
    secret_store: SecretStore,
    lock_secrets_dir: Callable[[Path], None] | None = None,
) -> None:
    """Install the whole bundle before making it available to the service.

    The caller hardens the data directory first. Pairing locks the sealed files before
    publishing config. The existing developer bundle caller may still lock them afterwards.

    Owner: SV-Client · Task: T-109
    """
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    marker = data_dir / PROVISION_PENDING_FILENAME
    if not provisioning_pending(data_dir):
        mark_provisioning_pending(data_dir)
    _install_credentials(bundle, data_dir, secret_store)
    for leftover in (data_dir / _REFRESH_KEY, secrets_dir / _REFRESH_KEY):
        leftover.unlink(missing_ok=True)
    profiles = ProfileStore(data_dir / "profiles.json")
    if isinstance(bundle, EnrollmentBundle):
        profiles.bind(bundle.sid, bundle.child_id)
    else:
        # A developer bundle names no Windows account. A binding to another child would refuse every later pairing.
        for stale in profiles.children() - {str(tomllib.loads(bundle.config_text).get("child_id", "")).lower()}:
            profiles.unbind(stale)
    if lock_secrets_dir is not None:
        lock_secrets_dir(secrets_dir)
    _write_atomic(data_dir / "config.toml", bundle.config_text.encode("utf-8"))
    marker.unlink()
