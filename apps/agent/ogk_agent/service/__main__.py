"""Exe entry point: no arguments -> hand over to the SCM; with arguments -> a command.

    python -m ogk_agent.service debug            run in the console, any OS (Ctrl+C stops)
    python -m ogk_agent.service debug --dev-tray  use the visible tray stand-in from a checkout
    python -m ogk_agent.service start | stop     standard pywin32 commands (Windows)
    dns-restore | diagnose                       DNS maintenance commands (Windows)
    doh-apply | doh-restore                      set or undo the DoH blocking (Windows, elevated)
    setup texts | preflight | stop | apply | remove
                                                 installer/uninstaller steps (T-060)
    install / remove                             use the scripts in apps/agent/installer/dev/

With no argument the process expects to have been started BY the Service Control
Manager: that is how the service runs, registered as `python.exe -m ogk_agent.service`
by the developer scripts, and later as the packaged `ogk-service.exe` (T-060).

The Windows module is imported only inside the Windows branch, so this file can be
imported, type-checked and tested on macOS and Linux. Imports are absolute because
PyInstaller runs this file as a plain script.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import get_args

from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup, DnsBackupError
from ogk_agent.platform.ports import (
    DOH_BUSY_CODE,
    DohBackupError,
    DohBlocker,
    DohBusyError,
    DohEndpoint,
    PortOwnerProbe,
    SystemDnsConfigurator,
)
from ogk_agent.platform.windows.address_ranges import validate_exempt_address
from ogk_agent.service.config import AgentConfig, ConfigError, ErrorCode, load_config_lenient
from ogk_agent.service.dns_tools import (
    diagnose,
    diagnose_dot_exemption,
    diagnose_protections,
    dns_restore,
    doh_apply,
    doh_restore,
)
from ogk_agent.service.host import ServiceEntry
from ogk_agent.service.paths import service_data_dir
from ogk_agent.service.resources import find_doh_endpoints

type EndpointLoader = Callable[[Path], Sequence[DohEndpoint]]

# A developer message for someone who runs the service on the wrong OS; the product's
# user-visible strings (service name and description) are in the catalogs.
NOT_WINDOWS = (
    "The OGK service runs only on Windows 10/11. On this system use "
    "'python -m ogk_agent.service debug', the tests and the fakes."
)
USE_DEV_SCRIPTS = (
    "Install and remove the service with apps/agent/installer/dev/Install-OgkService.ps1 and "
    "Remove-OgkService.ps1 (elevated PowerShell). pywin32's own 'install' registers "
    "pythonservice.exe, which fails with error 1053 inside a uv virtual environment."
)
ERROR_SHARING_VIOLATION = 32  # Windows: another program has the file open
NOT_ELEVATED = 'access denied: open PowerShell with "Run as administrator" and run the command again'
# The way out that needs no OGK code, so a machine is never left without DNS.
MANUAL_DNS_FIX = (
    "manual fix, for each adapter shown by 'netsh interface ip show dnsservers':\n"
    '  netsh interface ipv4 delete dnsservers name="<adapter>" address=all\n'
    '  netsh interface ipv6 delete dnsservers name="<adapter>" address=all\n'
    '  (for a DHCP adapter use: netsh interface ipv4 set dnsservers name="<adapter>" source=dhcp)'
)


def _load_windows_entry() -> ServiceEntry:
    """Import the pywin32 adapter only now, on Windows. Owner: SV-Client · Task: T-013"""
    from ogk_agent.platform.windows.service_framework import WindowsServiceEntry

    return WindowsServiceEntry()


def _run_debug(*, dev_tray: bool = False) -> int:
    """Run the production agent in the console. Owner: SV-Client · Task: T-013"""
    from ogk_agent.service.agent import build_production_agent
    from ogk_agent.service.console import run_console

    return (
        run_console(lambda: build_production_agent(dev_tray=True)) if dev_tray else run_console(build_production_agent)
    )


def _run_status() -> int:
    """Print the current agent status file (`status.json`) and return 0, or 1 if unavailable.

    Owner: SV-Client · Task: T-021
    """
    from ogk_agent.service.paths import service_data_dir
    from ogk_agent.service.status import StatusUnavailable, format_status, read_status

    status_path = service_data_dir() / "status.json"
    try:
        snapshot = read_status(status_path)
    except StatusUnavailable:
        print("status_unavailable: status.json is missing or unreadable.", file=sys.stderr)
        return 1
    print(format_status(snapshot))
    return 0


def _load_dns_configurator(platform: str) -> SystemDnsConfigurator:
    if platform == "win32":
        from ogk_agent.platform.windows.dns_config import WindowsDnsConfigurator

        return WindowsDnsConfigurator()
    from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator

    return FakeDnsConfigurator()


def _load_doh_blocker(platform: str) -> DohBlocker:
    if platform == "win32":
        from ogk_agent.platform.windows.firewall import WindowsDohBlocker

        return WindowsDohBlocker(data_dir=service_data_dir(platform=platform))
    from ogk_agent.platform.fake.firewall import FakeDohBlocker

    return FakeDohBlocker()


def _load_port_probe(platform: str) -> PortOwnerProbe:
    if platform == "win32":
        from ogk_agent.platform.windows.diagnose import WindowsPortOwnerProbe

        return WindowsPortOwnerProbe()
    from ogk_agent.platform.fake.diagnose import FakePortOwnerProbe

    return FakePortOwnerProbe()


_BACKUP_CODES = frozenset(
    {
        "dns_backup_corrupt",
        "dns_backup_unreadable",
        "doh_backup_corrupt",
        "doh_backup_unreadable",
        "doh_backup_too_large",
        "doh_backup_invalid",
    }
)


def _backup_code(error: Exception) -> str:
    """Print only a known fixed code: an error message could carry a path from a wrapped I/O failure.

    One cause gets a hint, because the code alone does not lead to it: only administrators may read the backups.
    """
    text = str(error)
    code = text if text in _BACKUP_CODES else "backup_error"
    cause = error.__cause__
    in_use = getattr(cause, "winerror", None) == ERROR_SHARING_VIOLATION  # also a PermissionError in Python
    return f"{code}\n{NOT_ELEVATED}" if isinstance(cause, PermissionError) and not in_use else code


def _config_code(error: ConfigError) -> str:
    """Print only a known fixed code, never the text of the config file.

    Owner: SV-Client · Task: T-081
    """
    text = str(error)
    return text if text in get_args(ErrorCode) else "config_error"


def _dot_server_for_apply(config: AgentConfig, dot_error: str | None) -> str | None:
    """Keep the full block on DoT errors and report a fixed reason code.

    Owner: SV-Client · Task: T-082
    """
    if dot_error is not None:
        print("dot_exemption_skipped reason=config_bad_value", file=sys.stderr)
    elif config.dot_mode == "strict" and config.dot_server is not None:
        target = validate_exempt_address(config.dot_server)
        if not isinstance(target, str):
            return str(target)
        print(f"dot_exemption_skipped reason={target}", file=sys.stderr)
    return None


def _safe_reason(exc: Exception) -> str:
    """Name the cause only if it is one of our fixed texts: other messages can hold paths or addresses.

    Owner: SV-Client · Task: T-116
    """
    text = str(exc)
    fixed = re.fullmatch(r"doh_(?!apply_failed$)[a-z_]{1,40}|PowerShell exited with code -?[0-9]{1,10}", text)
    return f" reason={text}" if fixed else ""


def _run_doh_apply(platform: str, blocker: DohBlocker | None, load_endpoints: EndpointLoader | None) -> int:
    """Load the endpoint list and proxy setting before touching the machine.

    Owner: SV-Client · Tasks: T-081, T-083
    """
    try:
        data_dir = service_data_dir(platform=platform)
        endpoints = (load_endpoints or find_doh_endpoints)(data_dir)
        if not endpoints:
            print("doh_apply_failed: no endpoints", file=sys.stderr)
            return 1
        try:
            config, dot_error = load_config_lenient(data_dir / "config.toml")
        except ConfigError as exc:  # nothing was changed yet, so there is nothing to restore
            print(_config_code(exc), file=sys.stderr)
            return 1
        if sys.stdout.isatty():  # a person is watching, and nothing else is printed until the end
            print("setting the firewall rules; this can take a few minutes, please wait")
        status = doh_apply(
            blocker or _load_doh_blocker(platform),
            endpoints,
            allow_proxy=config.allow_proxy,
            dot_server=_dot_server_for_apply(config, dot_error),
        )
    except DohBusyError:  # another writer holds the lock and nothing was changed
        print(DOH_BUSY_CODE, file=sys.stderr)
        return 1
    except DohBackupError as exc:  # a fixed code, and nothing was changed from the damaged file
        print(_backup_code(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('doh_apply_interrupted\nrun "doh-apply" again, or "doh-restore" to undo it', file=sys.stderr)
        return 130
    except Exception as exc:
        # Rules are only removed after the new set is verified and enabled, so restoring would only remove protection.
        print(f'doh_apply_failed{_safe_reason(exc)}\nno protection was removed; run "doh-apply" again', file=sys.stderr)
        return 1
    if status is None:  # the apply finished; only the report failed
        print("doh_applied")
        print("doh_status_failed", file=sys.stderr)
        return 0
    print(f"rules={status.firewall_rules} policies={len(status.browser_policies)}")
    return 0


def _run_diagnose(platform: str, probe: PortOwnerProbe | None, blocker: DohBlocker) -> None:
    """Show the exemption status even if the older diagnostics fail.

    Owner: SV-Client · Task: T-082
    """
    try:
        print(*diagnose(probe or _load_port_probe(platform)), sep="\n")
        print(*diagnose_protections(blocker), sep="\n")
    finally:
        config_path = service_data_dir(platform=platform) / "config.toml"
        print(diagnose_dot_exemption(blocker, config_path))


def _run_dns_command(
    command: str,
    platform: str,
    *,
    dns_configurator: SystemDnsConfigurator | None,
    dns_backup: DnsBackup | None,
    doh_blocker: DohBlocker | None,
    port_probe: PortOwnerProbe | None,
    load_doh_endpoints: EndpointLoader | None = None,
) -> int:
    """Refuse these commands off Windows without touching anything, and return a short code on errors."""
    if platform != "win32":
        print(f"{command}: Windows only", file=sys.stderr)
        return 2
    if command == "doh-apply":
        return _run_doh_apply(platform, doh_blocker, load_doh_endpoints)
    try:
        if command == "dns-restore":
            backup = dns_backup or DnsBackup(service_data_dir(platform=platform) / BACKUP_FILENAME)
            restored = dns_restore(dns_configurator or _load_dns_configurator(platform), backup)
            print(f"restored={restored}")
        elif command == "doh-restore":
            restored = doh_restore(doh_blocker or _load_doh_blocker(platform))
            print(f"restored={'unknown' if restored is None else restored}")
        else:
            _run_diagnose(platform, port_probe, doh_blocker or _load_doh_blocker(platform))
    except DohBusyError:
        print(DOH_BUSY_CODE, file=sys.stderr)
        return 1
    except (DnsBackupError, DohBackupError) as exc:
        print(_backup_code(exc), file=sys.stderr)
        return 1
    except Exception:  # Adapter errors can include paths or addresses in their messages.
        print(f"{command.replace('-', '_')}_failed", file=sys.stderr)
        if command == "dns-restore":
            print(MANUAL_DNS_FIX, file=sys.stderr)
        return 1
    return 0


def _run_service_command(command: str, args: list[str], platform: str, load_entry: Callable[[], ServiceEntry]) -> int:
    """Everything else belongs to the Windows service framework. Owner: SV-Client · Task: T-013"""
    if platform != "win32":
        print(NOT_WINDOWS, file=sys.stderr)
        return 2
    if command in ("install", "remove"):
        print(USE_DEV_SCRIPTS, file=sys.stderr)
        return 2
    entry = load_entry()
    if not command:
        entry.run_under_scm()
        return 0
    return entry.handle_command_line(args)


def main(
    argv: Sequence[str] | None = None,
    *,
    platform: str = sys.platform,
    load_entry: Callable[[], ServiceEntry] = _load_windows_entry,
    run_debug: Callable[[], int] = _run_debug,
    dns_configurator: SystemDnsConfigurator | None = None,
    dns_backup: DnsBackup | None = None,
    doh_blocker: DohBlocker | None = None,
    port_probe: PortOwnerProbe | None = None,
    load_doh_endpoints: EndpointLoader | None = None,
) -> int:
    """Choose the branch and return the process exit code (2 = refused).

    Owner: SV-Client · Task: T-013, T-021
    """
    args = list(sys.argv if argv is None else argv)
    command = args[1] if len(args) > 1 else ""
    if "--dev-tray" in args[1:]:
        from ogk_agent.service.resources import dev_tray_available

        if args[1:] != ["debug", "--dev-tray"] or not dev_tray_available():
            print("--dev-tray is only available with the source debug command.", file=sys.stderr)
            return 2
        return _run_debug(dev_tray=True)
    if command == "debug":  # no SCM and no pywin32: works on every OS
        return run_debug()
    if command == "status":  # reads status.json directly: works on every OS
        return _run_status()
    if command == "setup":  # T-060 installer/uninstaller subcommands
        from ogk_agent.setup.cli import run_setup_cli

        return run_setup_cli(
            args[2:],
            platform=platform,
            dns_configurator=dns_configurator,
            doh_blocker=doh_blocker,
        )
    if command in ("dns-restore", "doh-apply", "doh-restore", "diagnose"):
        return _run_dns_command(
            command,
            platform,
            dns_configurator=dns_configurator,
            dns_backup=dns_backup,
            doh_blocker=doh_blocker,
            port_probe=port_probe,
            load_doh_endpoints=load_doh_endpoints,
        )
    return _run_service_command(command, args, platform, load_entry)


if __name__ == "__main__":
    sys.exit(main())
