"""Pair an installed service while keeping its DNS proxy available during enrollment.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from contextlib import closing, suppress
from dataclasses import dataclass, field
from pathlib import Path

from ogk_core.protocol.messages import EnrollResponse, normalize_enroll_code

from ogk_agent.modules.deprovision import delete_child_files
from ogk_agent.platform.ports import SecretStore
from ogk_agent.platform.setup_ports import SetupHost, SetupHostError
from ogk_agent.platform.windows.writer_lock import FileWriterLock
from ogk_agent.service.config import AgentConfig, ConfigError, load_config_lenient
from ogk_agent.service.identity import SERVICE_NAME
from ogk_agent.service.profile_requests import remove_request_files
from ogk_agent.setup.apply import _check_apply_preconditions, start_applied_service
from ogk_agent.setup.bundle import (
    BundleError,
    EnrollmentBundle,
    apply_bundle,
    mark_provisioning_pending,
    provisioning_child_matches,
)
from ogk_agent.setup.connection import Connection, validate_connection_folder
from ogk_agent.setup.enroll import EnrollmentError, EnrollOnce, enroll
from ogk_agent.setup.identity import PairingIdentity, create_identity
from ogk_agent.setup.result import StepResult, path_is_safe
from ogk_agent.setup.service_guard import service_conflict
from ogk_agent.store.deprovision import DeprovisionStore, DeprovisionStoreCorrupt, DeprovisionStoreUnreadable
from ogk_agent.store.outbox import Outbox
from ogk_agent.store.profiles import ProfileLimitError, ProfileStore
from ogk_agent.store.request_store import REQUESTS_FILENAME, RequestStore
from ogk_agent.store.upgrade import upgrade_single_child_storage


@dataclass(frozen=True, slots=True)
class _AccountBinding:
    """Keep the checked account and the current config for installing the new enrollment."""

    sid: str = field(repr=False)
    config: AgentConfig = field(repr=False)


def _read_code_file(path: Path) -> str:
    """Read a single short code and remove it even when reading or decoding fails."""
    try:
        if path.is_symlink() or not path.is_file():
            raise EnrollmentError("code_malformed")
        with path.open("rb") as stream:
            code = stream.read(65)
        if len(code) > 64:
            raise EnrollmentError("code_malformed")
        return normalize_enroll_code(code.decode("utf-8-sig"))
    except (OSError, ValueError):
        raise EnrollmentError("code_malformed") from None
    finally:
        path.unlink(missing_ok=True)


def _checked_binding(host: SetupHost, child_account: str, data_dir: Path) -> _AccountBinding:
    """Reject an account already assigned to a different installed child before spending a code."""
    sid = host.account_sid(child_account)
    config, dot_error = load_config_lenient(data_dir / "config.toml")
    if dot_error is not None:
        raise BundleError("bundle_invalid_config")
    profiles = ProfileStore(data_dir / "profiles.json")
    mapped_child = profiles.child_of(sid)
    if (
        mapped_child is not None
        and mapped_child != config.child_id
        # `config.toml` keeps naming a child after he was removed; then nothing is refused for his sake.
        and config.child_id in profiles.children()
        and not provisioning_child_matches(data_dir, mapped_child)
    ):
        raise EnrollmentError("account_mapped")
    return _AccountBinding(sid, config)


def _archive_previous_child(data_dir: Path, child_id: str) -> None:
    """Keep the old child's files out of the single-child runtime's active paths."""
    upgrade_single_child_storage(data_dir, child_id)
    if (data_dir / "outbox.sqlite3").is_file():
        with closing(Outbox(data_dir / "outbox.sqlite3")) as outbox:
            outbox.clear_child(child_id)
    ProfileStore(data_dir / "profiles.json").unbind(child_id)


def _release_siblings(data_dir: Path, child_id: str) -> None:
    """Free the accounts of the other children: the server does not carry them to the new device (T-084 D10.1).

    Their queued events belong to the old device and can no longer be sent. The parent adds
    each child again with a new code.
    """
    profiles = ProfileStore(data_dir / "profiles.json")
    siblings = profiles.children() - {child_id}
    if siblings and (data_dir / "outbox.sqlite3").is_file():
        with closing(Outbox(data_dir / "outbox.sqlite3")) as outbox:
            for sibling in siblings:
                outbox.clear_child(sibling)
    for sibling in siblings:
        profiles.unbind(sibling)


def _children_without_account(before: dict[str, str], child_id: str, sid: str) -> int:
    """How many other children lose their account, so their accounts have no rules until added again.

    A child whose account is the one just paired is not counted: that account has rules.
    """
    return len({child for account, child in before.items() if account != sid and child != child_id})


def _ordered_removals(data_dir: Path) -> tuple[str, ...]:
    """The children whose removal the parent ordered and the service had not finished.

    A damaged list names nobody. A list that cannot be read right now may name somebody, so the step
    stops and keeps the file: going on would delete it and leave that child's data on the PC.
    """
    try:
        return DeprovisionStore(data_dir / "deprovision.json").list()
    except DeprovisionStoreUnreadable:  # a subclass of the next one, so it must come first
        raise BundleError("removal_list_unreadable") from None
    except DeprovisionStoreCorrupt:
        return ()


def _finish_removals(data_dir: Path, pending: tuple[str, ...], legacy_child: str | None) -> None:
    """Delete the data of children whose removal the parent ordered and the service had not finished.

    The order came from the old device's server, so nobody would send it again after pairing.
    """
    requests = RequestStore(data_dir / REQUESTS_FILENAME)
    for child_id in pending:
        delete_child_files(data_dir, child_id, legacy_child=legacy_child)
        if (data_dir / "outbox.sqlite3").is_file():
            with closing(Outbox(data_dir / "outbox.sqlite3")) as outbox:
                outbox.clear_child(child_id)
        if (data_dir / REQUESTS_FILENAME).is_file():
            requests.save([entry for entry in requests.load() if entry.child_id != child_id])
        ProfileStore(data_dir / "profiles.json").unbind(child_id)


def _forget_old_device(data_dir: Path) -> None:
    """Remove what only the old device may act on.

    A removal list that stayed would wipe the new pairing at the next start, and the
    sync flags say what the old pairing confirmed. Queued events stay: the server files them
    under the device of the token, whatever device they name.
    """
    for name in ("sync_state.json", "deprovision.json"):
        (data_dir / name).unlink(missing_ok=True)
    remove_request_files(data_dir)


def _service_settings(config: AgentConfig) -> str:
    """Carry over local service options when replacing only the PC's enrollment."""
    settings: dict[str, object] = {
        "strategy": config.strategy,
        "language": config.language,
        "lock_mode": config.lock_mode,
        "allow_proxy": config.allow_proxy,
        "dot_mode": config.dot_mode,
    }
    if config.dot_server is not None:
        settings["dot_server"] = config.dot_server
        settings["dot_pin_sha256"] = [pin.hex() for pin in config.dot_pins]
    return "".join(f"{key} = {json.dumps(value)}\n" for key, value in settings.items())


def _install_enrollment(
    host: SetupHost,
    data_dir: Path,
    secret_store: SecretStore,
    connection: Connection,
    identity: PairingIdentity,
    account: _AccountBinding,
    response: EnrollResponse,
) -> int:
    """Stop the writer only after enrollment and move legacy files if the PC changed children.

    Returns how many other children have to be added again.
    """
    child_id = str(response.child_id)
    if host.query_service(SERVICE_NAME).exists:
        host.stop_service(SERVICE_NAME)
    # Read again: the service was still running during the call and may have added a removal. This comes
    # before the marker, so a failure here leaves the old installation able to start.
    removals = _ordered_removals(data_dir)
    mark_provisioning_pending(data_dir, child_id=response.child_id)
    _finish_removals(data_dir, removals, account.config.child_id)
    before = ProfileStore(data_dir / "profiles.json").load()
    _forget_old_device(data_dir)
    current_child = account.config.child_id
    if current_child is not None and current_child != child_id:
        _archive_previous_child(data_dir, current_child)
    _release_siblings(data_dir, child_id)
    config_text = connection.installed_config(data_dir)
    config_text += f'device_id = "{response.device_id}"\nchild_id = "{child_id}"\n'
    config_text += _service_settings(account.config)
    keys = json.dumps({"keys": [{"kid": response.kid, "public_key": response.server_pubkey}]}).encode("utf-8")
    bundle = EnrollmentBundle(
        config_text,
        keys,
        connection.ca_pem,
        response.refresh_token.encode("ascii"),
        identity.private_key,
        account.sid,
        child_id,
    )
    apply_bundle(bundle, data_dir=data_dir, secret_store=secret_store, lock_secrets_dir=host.lock_secrets_dir)
    return _children_without_account(before, child_id, account.sid)


def recover_after_failure(host: SetupHost, data_dir: Path, restore_dns: Callable[[], None] | None) -> None:
    """Give DNS back and lock the secrets again after a failed step, without replacing the original error.

    The installer stops the service before pairing, so at any failure the adapters may still point to a
    DNS proxy that does not run. While the service runs, the adapters are its business and stay as they are.
    """
    try:
        # The saved DNS settings come from this folder: one that the child can write to is not trusted.
        if not host.is_elevated() or not path_is_safe(host.inspect_path(data_dir)):
            return
    except Exception:
        return
    with suppress(Exception):
        if restore_dns is not None:
            service = host.query_service(SERVICE_NAME)
            if service.exists and service.state == "STOPPED":
                restore_dns()
    secrets_dir = data_dir / "secrets"
    with suppress(Exception):
        if secrets_dir.is_dir():
            host.lock_secrets_dir(secrets_dir)


def _pair(
    host: SetupHost,
    child_account: str,
    data_dir: Path,
    install_dir: Path,
    connection: Connection,
    code: str,
    secret_store: SecretStore,
    enroll_once: EnrollOnce,
    restore_dns: Callable[[], None] | None,
) -> StepResult:
    """Run the single-writer part of setup, including repair on a PC left with no DNS proxy."""
    host.harden_data_dir(data_dir)  # before the lock file: it must not create the folder with inherited rights
    with FileWriterLock(data_dir, filename="pair.lock").acquire():
        account = _checked_binding(host, child_account, data_dir)
        _ordered_removals(data_dir)  # only a check: an unreadable list must stop the step before the code is spent
        service = host.query_service(SERVICE_NAME)
        if restore_dns is not None and service.exists and service.state == "STOPPED":
            # One adapter that cannot be restored must not stop the repair: others may already work.
            with suppress(Exception):
                restore_dns()
        identity = create_identity(data_dir, host.machine_guid())
        response = asyncio.run(enroll_once(connection, code, identity.fingerprint_hash, identity.public_key))
        released = _install_enrollment(host, data_dir, secret_store, connection, identity, account, response)
        result = start_applied_service(host, data_dir=data_dir, install_dir=install_dir)
        if released and result.exit_code == 0:
            return StepResult(0, "children_released", "installer.pair.children_released", {"count": released})
        return result


def run_pair(
    *,
    host: SetupHost,
    child_account: str,
    install_dir: Path,
    data_dir: Path,
    connection_dir: Path,
    code_file: Path,
    secret_store: SecretStore,
    enroll_once: EnrollOnce = enroll,
    restore_dns: Callable[[], None] | None = None,
) -> StepResult:
    """Pair one standard account, consuming the transient code file on every exit path."""
    result = _checked_pair(
        host, child_account, install_dir, data_dir, connection_dir, code_file, secret_store, enroll_once, restore_dns
    )
    if result.exit_code != 0:  # the one place for every failure: before the call, after it, or at the start
        recover_after_failure(host, data_dir, restore_dns)
    return result


def _checked_pair(
    host: SetupHost,
    child_account: str,
    install_dir: Path,
    data_dir: Path,
    connection_dir: Path,
    code_file: Path,
    secret_store: SecretStore,
    enroll_once: EnrollOnce,
    restore_dns: Callable[[], None] | None,
) -> StepResult:
    """Check everything that can be checked, pair, and turn every error into its result code."""
    try:
        code = _read_code_file(code_file)
        if (result := _check_apply_preconditions(host, child_account, data_dir)) is not None:
            return result
        if (result := service_conflict(host, install_dir, event="setup_pair_refused")) is not None:
            return result
        connection = validate_connection_folder(connection_dir)
        return _pair(
            host, child_account, data_dir, install_dir, connection, code, secret_store, enroll_once, restore_dns
        )
    except EnrollmentError as exc:
        return StepResult(1, exc.code, f"installer.pair.{exc.code}", exc.params)
    except ProfileLimitError:
        return StepResult(1, "profile_limit", "installer.pair.profile_limit")
    except (BundleError, ConfigError, SetupHostError) as exc:
        return StepResult(1, exc.code, "installer.apply_failed", {"code": exc.code})
    except Exception:
        return StepResult(1, "apply_error", "installer.apply_failed", {"code": "apply_error"})
