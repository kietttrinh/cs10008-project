"""CLI dispatcher and output contract for `ogk-service.exe setup <step>` (spec §0b).

Output contract (read by the Inno Setup wizard via `ExecAndCaptureOutput`):
- Lines before the last line: catalog message in Vietnamese, then English.
- Last stdout line: `RESULT <code>`.
- Exit codes: 0 = done, 1 = refused or failed, 2 = usage or unsupported OS.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

import structlog

from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
from ogk_agent.platform.ports import DohBlocker, SecretStore, SystemDnsConfigurator
from ogk_agent.platform.setup_ports import SetupHost
from ogk_agent.service.logging_setup import drop_private_keys
from ogk_agent.service.paths import resolve_service_data_dir
from ogk_agent.setup.apply import run_apply
from ogk_agent.setup.preflight import run_preflight
from ogk_agent.setup.remove import DEFAULT_VERIFY_HOST, run_remove
from ogk_agent.setup.result import StepResult, default_install_dir
from ogk_agent.setup.stop import run_stop
from ogk_agent.setup.texts import bilingual_message, render_setup_texts


class _SetupArgumentParser(argparse.ArgumentParser):
    """Raise `ValueError` instead of exiting so `run_setup_cli` prints the RESULT contract."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValueError(message)


def _build_parser() -> _SetupArgumentParser:
    parser = _SetupArgumentParser(prog="ogk-service setup", add_help=False)
    sub = parser.add_subparsers(dest="step", required=True)

    p_texts = sub.add_parser("texts", add_help=False)
    p_texts.add_argument("--out", required=True, type=Path)

    p_pre = sub.add_parser("preflight", add_help=False)
    p_pre.add_argument("--child", required=True)
    p_pre.add_argument("--bundle", type=Path, default=None)

    sub.add_parser("stop", add_help=False)

    p_apply = sub.add_parser("apply", add_help=False)
    p_apply.add_argument("--child", required=True)
    p_apply.add_argument("--bundle", type=Path, default=None)
    p_apply.add_argument("--reprovision", action="store_true")

    p_remove = sub.add_parser("remove", add_help=False)
    p_remove.add_argument("--verify-host", default=DEFAULT_VERIFY_HOST)
    return parser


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


def _run_texts_step(out_dir: Path) -> StepResult:
    """Render `consent.txt` and `messages.iss` into `out_dir`."""
    try:
        render_setup_texts(out_dir)
    except Exception:
        return StepResult(1, "texts_failed", "installer.apply_failed", {"code": "texts_failed"})
    return StepResult(0, "ok", "installer.preflight_ok")


def _emit(result: StepResult) -> int:
    """Print bilingual catalog lines followed by `RESULT <code>` and return `exit_code`."""
    for line in bilingual_message(result.message_key, **result.params):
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
    try:
        parsed = _build_parser().parse_args(list(argv))
    except ValueError:
        return _emit(StepResult(2, "usage", "installer.usage"))
    if parsed.step == "texts":
        return _emit(_run_texts_step(parsed.out))
    if platform != "win32" and host is None:
        return _emit(StepResult(2, "windows_only", "installer.usage"))
    result = _dispatch_windows_step(
        parsed,
        host=host if host is not None else _load_default_host(),
        dns_configurator=dns_configurator,
        doh_blocker=doh_blocker,
        secret_store=secret_store,
        install_dir=install_dir if install_dir is not None else default_install_dir(),
        data_dir=data_dir if data_dir is not None else resolve_service_data_dir(platform=platform),
    )
    return _emit(result)
