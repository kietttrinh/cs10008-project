"""CLI dispatcher and output contract for `ogk-service.exe setup <step>` (spec §0b).

`--lang vi|en` before the step picks one language for the messages; without it both are printed.

Output contract (read by the Inno Setup wizard via `ExecAndCaptureOutput`):
- Lines before the last line: catalog message in Vietnamese, then English.
  A successful connection preview prints the server address instead.
- Last stdout line: `RESULT <code>`.
- Exit codes: 0 = done, 1 = refused or failed, 2 = usage or unsupported OS.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from contextlib import ExitStack, suppress
from contextvars import ContextVar
from pathlib import Path

import structlog

from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup, restore_adapters
from ogk_agent.platform.ports import DohBlocker, SecretStore, SystemDnsConfigurator
from ogk_agent.platform.setup_ports import SetupHost
from ogk_agent.service.logging_setup import drop_private_keys
from ogk_agent.service.paths import resolve_service_data_dir
from ogk_agent.setup.accounts import run_accounts
from ogk_agent.setup.add_child import run_add_child
from ogk_agent.setup.apply import run_apply
from ogk_agent.setup.describe import run_describe_connection
from ogk_agent.setup.pair import recover_after_failure, run_pair
from ogk_agent.setup.preflight import run_preflight
from ogk_agent.setup.remove import DEFAULT_VERIFY_HOST, run_remove
from ogk_agent.setup.result import StepResult, default_install_dir
from ogk_agent.setup.stop import run_stop
from ogk_agent.setup.texts import bilingual_message, render_setup_texts


class _SetupArgumentParser(argparse.ArgumentParser):
    """Raise `ValueError` instead of exiting so `run_setup_cli` prints the RESULT contract."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValueError("setup_usage")


# The language the parent chose in the wizard; None prints both.
_language: ContextVar[str | None] = ContextVar("setup_language", default=None)


def _build_parser() -> _SetupArgumentParser:
    parser = _SetupArgumentParser(prog="ogk-service setup", add_help=False)
    sub = parser.add_subparsers(dest="step", required=True)

    _add_wizard_queries(sub)

    p_texts = sub.add_parser("texts", add_help=False)
    p_texts.add_argument("--out", required=True, type=Path)
    p_texts.add_argument("--notices", required=True, type=Path)

    p_pre = sub.add_parser("preflight", add_help=False)
    p_pre.add_argument("--child", required=True)
    p_pre.add_argument("--bundle", type=Path, default=None)
    p_pre.add_argument("--connection", type=Path, default=None)

    sub.add_parser("stop", add_help=False)

    p_apply = sub.add_parser("apply", add_help=False)
    p_apply.add_argument("--child", required=True)
    p_apply.add_argument("--bundle", type=Path, default=None)
    p_apply.add_argument("--reprovision", action="store_true")

    p_pair = sub.add_parser("pair", add_help=False, allow_abbrev=False)
    p_pair.add_argument("--child", required=True, type=Path, metavar="ACCOUNT_FILE")
    p_pair.add_argument("--connection", required=True, type=Path)
    p_pair.add_argument("--code-file", required=True, type=Path)

    p_add = sub.add_parser("add-child", add_help=False, allow_abbrev=False)
    p_add.add_argument("--child", required=True, type=Path, metavar="ACCOUNT_FILE")
    p_add.add_argument("--code-file", required=True, type=Path)

    p_remove = sub.add_parser("remove", add_help=False)
    p_remove.add_argument("--verify-host", default=DEFAULT_VERIFY_HOST)
    return parser


def _add_wizard_queries(sub: argparse._SubParsersAction[_SetupArgumentParser]) -> None:
    """Add the two commands that supply data to the wizard pages.

    Owner: SV-Client · Task: T-116
    """
    accounts = sub.add_parser("accounts", add_help=False, allow_abbrev=False)
    accounts.add_argument("--out", required=True, type=Path)

    describe = sub.add_parser("describe-connection", add_help=False, allow_abbrev=False)
    describe.add_argument("--folder", required=True, type=Path)
    describe.add_argument("--require-protected", action="store_true")


def _reconfigure_utf8_streams() -> None:
    """Switch stdout and stderr to UTF-8 before printing anything.

    On Windows, Python's default pipe encoding follows the system ANSI code page
    (such as cp1252 or cp1258), while the Inno Setup wizard decodes captured
    output as UTF-8. Reconfiguring both streams upfront prevents mojibake or
    `UnicodeEncodeError` when printing Vietnamese catalog messages.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")


def _configure_stderr_logging() -> None:
    """Route structlog to stderr so only bilingual catalog lines and RESULT reach stdout.

    The processor chain is set in full, never inherited: a chain left by the service's stdlib setup would pass
    `extra=` to `PrintLogger` and crash the step, and the privacy filter must run here as it does in the service
    (no path or user name in a log line).
    """
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            drop_private_keys,
            structlog.processors.KeyValueRenderer(key_order=["timestamp", "level", "event"], drop_missing=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        logger_factory=lambda *_args: structlog.PrintLogger(file=sys.stderr),
        cache_logger_on_first_use=False,
    )


def _run_texts_step(out_dir: Path, notices: Path) -> StepResult:
    """Render the agreements and `messages.iss` into `out_dir`."""
    try:
        render_setup_texts(out_dir, notices)
    except Exception:
        return StepResult(1, "texts_failed", "installer.apply_failed", {"code": "texts_failed"})
    return StepResult(0, "ok", "installer.preflight_ok")


def _emit(result: StepResult, *, address: str | None = None) -> int:
    """Print the step's display lines and the wizard's final result code.

    Owner: SV-Client · Task: T-116
    """
    if address is not None:
        lines = [address]
    else:
        language = _language.get()
        both = dict(zip(("vi", "en"), bilingual_message(result.message_key, **result.params), strict=True))
        lines = [both[language]] if language in both else list(both.values())
    for line in lines:
        print(line)
    print(f"RESULT {result.result_code}")
    return result.exit_code


def _load_default_host() -> SetupHost:
    from ogk_agent.platform.windows.setup_host import WindowsSetupHost

    return WindowsSetupHost()


def _load_default_dns() -> SystemDnsConfigurator:
    from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

    return WindowsDnsConfigurator()


def _load_default_doh(data_dir: Path) -> DohBlocker:
    from ogk_agent.platform.windows.firewall import WindowsDohBlocker

    return WindowsDohBlocker(data_dir=data_dir)


def _load_default_secrets(data_dir: Path) -> SecretStore:
    from ogk_agent.platform.windows.secrets import DpapiSecretStore

    return DpapiSecretStore(data_dir / "secrets")


def _dispatch_windows_step(
    parsed: argparse.Namespace,
    *,
    host: SetupHost,
    dns_configurator: SystemDnsConfigurator | None,
    doh_blocker: DohBlocker | None,
    secret_store: SecretStore | None,
    install_dir: Path,
    data_dir: Path,
) -> StepResult:
    if parsed.step == "preflight":
        return run_preflight(
            host=host,
            dns_configurator=dns_configurator or _load_default_dns(),
            child_account=parsed.child,
            install_dir=install_dir,
            data_dir=data_dir,
            bundle_dir=parsed.bundle,
            connection_dir=parsed.connection,
        )
    if parsed.step == "stop":
        return run_stop(host=host, install_dir=install_dir)
    if parsed.step == "apply":
        return run_apply(
            host=host,
            child_account=parsed.child,
            install_dir=install_dir,
            data_dir=data_dir,
            bundle_dir=parsed.bundle,
            reprovision=parsed.reprovision,
            secret_store=secret_store or _load_default_secrets(data_dir),
        )
    return run_remove(
        host=host,
        dns_configurator=dns_configurator or _load_default_dns(),
        dns_backup=DnsBackup(data_dir / BACKUP_FILENAME),
        doh_blocker=doh_blocker or _load_default_doh(data_dir),
        install_dir=install_dir,
        data_dir=data_dir,
        verify_host=parsed.verify_host,
    )


# The steps that receive the account and the code in private files.
_PRIVATE_FILE_STEPS = frozenset({"pair", "add-child"})


def _pair_input_paths(argv: Sequence[str]) -> list[Path]:
    """Find private input files even if parsing or loading the Windows host fails."""
    if not argv or argv[0] not in _PRIVATE_FILE_STEPS:
        return []
    paths = []
    for index, argument in enumerate(argv[1:], start=1):
        flag, separator, value = argument.partition("=")
        if flag in {"--child", "--code-file"}:
            if not separator and index + 1 < len(argv):
                value = argv[index + 1]
            if value and (separator or not value.startswith("-")):
                paths.append(Path(value))
    return paths


def _read_account_file(path: Path) -> str | None:
    """The account name, or None when the file is missing or does not hold one. The file is removed."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as stream:
            account = stream.read(1025).decode("utf-8-sig").strip()
        path.unlink()
    except (OSError, UnicodeDecodeError):
        return None
    return account if account and len(account) <= 256 and account.isprintable() else None


def _pair_cli(
    parsed: argparse.Namespace,
    *,
    host: SetupHost,
    secret_store: SecretStore | None,
    dns_configurator: SystemDnsConfigurator | None,
    install_dir: Path,
    data_dir: Path,
) -> StepResult:
    """Pass the account by file so the process list never displays its name."""

    def restore_dns() -> None:
        backup_path = data_dir / BACKUP_FILENAME
        if backup_path.is_file():
            restore_adapters(dns_configurator or _load_default_dns(), DnsBackup(backup_path))

    account = _read_account_file(parsed.child)
    if account is None:
        if parsed.step == "pair":  # the wizard stopped the service before this step, as for every other refusal
            recover_after_failure(host, data_dir, restore_dns)
        return StepResult(1, "child_not_found", "installer.child_not_found")

    if parsed.step == "add-child":
        return run_add_child(
            host=host,
            child_account=account,
            install_dir=install_dir,
            data_dir=data_dir,
            code_file=parsed.code_file,
        )

    return run_pair(
        host=host,
        child_account=account,
        install_dir=install_dir,
        data_dir=data_dir,
        connection_dir=parsed.connection,
        code_file=parsed.code_file,
        secret_store=secret_store or _load_default_secrets(data_dir),
        restore_dns=restore_dns,
    )


def _remove_pair_input(path: Path) -> None:
    """Try to delete a temporary input without masking an error about that input."""
    with suppress(OSError):
        path.unlink(missing_ok=True)


def _run_pair_cli(
    argv: Sequence[str],
    *,
    platform: str,
    host: SetupHost | None,
    dns_configurator: SystemDnsConfigurator | None,
    secret_store: SecretStore | None,
    install_dir: Path | None,
    data_dir: Path | None,
) -> StepResult:
    """Own both temporary files from invocation through dispatch, including early exits."""
    with ExitStack() as cleanup:
        for path in _pair_input_paths(argv):
            cleanup.callback(_remove_pair_input, path)
        try:
            parsed = _build_parser().parse_args(list(argv))
        except ValueError:
            return StepResult(2, "usage", "installer.usage")
        if platform != "win32" and host is None:
            return StepResult(2, "windows_only", "installer.usage")
        return _pair_cli(
            parsed,
            host=host if host is not None else _load_default_host(),
            dns_configurator=dns_configurator,
            secret_store=secret_store,
            install_dir=install_dir if install_dir is not None else default_install_dir(),
            data_dir=data_dir if data_dir is not None else resolve_service_data_dir(platform=platform),
        )


def run_setup_cli(
    argv: Sequence[str],
    *,
    platform: str = sys.platform,
    host: SetupHost | None = None,
    dns_configurator: SystemDnsConfigurator | None = None,
    doh_blocker: DohBlocker | None = None,
    secret_store: SecretStore | None = None,
    install_dir: Path | None = None,
    data_dir: Path | None = None,
) -> int:
    """Parse `setup <step>` arguments, run the step, print bilingual lines + `RESULT <code>`.

    Owner: SV-Client · Task: T-060
    """
    _reconfigure_utf8_streams()
    _configure_stderr_logging()
    # Taken off first, so the steps below see the same arguments with and without it.
    _language.set(None)
    if len(argv) >= 2 and argv[0] == "--lang":
        _language.set(argv[1])
        argv = argv[2:]
    if argv and argv[0] in _PRIVATE_FILE_STEPS:
        try:
            result = _run_pair_cli(
                argv,
                platform=platform,
                host=host,
                dns_configurator=dns_configurator,
                secret_store=secret_store,
                install_dir=install_dir,
                data_dir=data_dir,
            )
        except Exception:
            result = StepResult(1, "apply_error", "installer.apply_failed", {"code": "apply_error"})
        return _emit(result)
    return _run_step_cli(argv, platform, host, dns_configurator, doh_blocker, secret_store, install_dir, data_dir)


def _run_step_cli(
    argv: Sequence[str],
    platform: str,
    host: SetupHost | None,
    dns_configurator: SystemDnsConfigurator | None,
    doh_blocker: DohBlocker | None,
    secret_store: SecretStore | None,
    install_dir: Path | None,
    data_dir: Path | None,
) -> int:
    """Run setup commands that do not receive private input files.

    Owner: SV-Client · Task: T-116
    """
    try:
        parsed = _build_parser().parse_args(list(argv))
    except ValueError:
        return _emit(StepResult(2, "usage", "installer.usage"))
    if parsed.step == "texts":
        return _emit(_run_texts_step(parsed.out, parsed.notices))
    if platform != "win32" and host is None:
        return _emit(StepResult(2, "windows_only", "installer.usage"))
    host = host if host is not None else _load_default_host()
    if parsed.step == "describe-connection":
        result, address = run_describe_connection(parsed.folder, host=host, require_protected=parsed.require_protected)
        return _emit(result, address=address)
    data_dir = data_dir if data_dir is not None else resolve_service_data_dir(platform=platform)
    if parsed.step == "accounts":
        return _emit(run_accounts(host=host, out=parsed.out, data_dir=data_dir))
    result = _dispatch_windows_step(
        parsed,
        host=host,
        dns_configurator=dns_configurator,
        doh_blocker=doh_blocker,
        secret_store=secret_store,
        install_dir=install_dir if install_dir is not None else default_install_dir(),
        data_dir=data_dir,
    )
    return _emit(result)
