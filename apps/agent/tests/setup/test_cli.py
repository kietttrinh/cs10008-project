"""TDD tests for `ogk_agent.setup.cli` exit codes and output contract (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

from pathlib import Path

import pytest
import structlog
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.firewall import FakeDohBlocker
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.setup.cli import run_setup_cli
from ogk_agent.setup.texts import bilingual_message

REPO = Path(__file__).resolve().parents[4]  # holds PRIVACY.md, which `setup texts` renders


def test_t060_cli_texts_outputs_bilingual_lines_and_result_ok(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "texts"
    code = run_setup_cli(["texts", "--out", str(out_dir), "--notices", str(REPO)], platform="darwin")
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT ok"
    assert (out_dir / "consent_vi.rtf").is_file()
    assert (out_dir / "messages.iss").is_file()


def test_t060_cli_unknown_subcommand_exits_2_with_result_usage(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_setup_cli(["nope"], platform="win32")
    assert code == 2
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT usage"
    # Bilingual lines appear before the RESULT line.
    assert len(lines) >= 3


def test_t060_cli_preflight_admin_child_exits_1_with_result_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host = FakeSetupHost(elevated=True, accounts={"kid": "admin"})
    code = run_setup_cli(
        ["preflight", "--child", "kid"],
        platform="win32",
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert code == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT child_is_admin"
    assert len(lines) >= 3


def test_t060_cli_windows_only_step_refused_off_windows_without_fake(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = run_setup_cli(["stop"], platform="darwin")
    assert code == 2
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT windows_only"


def test_t060_cli_remove_dispatches_and_prints_result(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "pd"
    data_dir.mkdir()
    host = FakeSetupHost(elevated=True)
    code = run_setup_cli(
        ["remove"],
        platform="win32",
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        doh_blocker=FakeDohBlocker(),
        secret_store=FakeSecretStore(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT ok"


def test_t060_cli_remove_reports_unmatched_backup_and_forwards_verify_host(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI `setup remove` renders the unmatched-backup catalog message and forwards `--verify-host`."""
    from ogk_agent.modules.dns_config import BACKUP_FILENAME, DnsBackup
    from ogk_agent.platform.ports import AdapterDns

    data_dir = tmp_path / "pd"
    data_dir.mkdir()
    backup = DnsBackup(data_dir / BACKUP_FILENAME)
    usb = AdapterDns(index=2, alias="USB", family="ipv4", up=False, dhcp=False, servers=("1.1.1.1",))
    backup.save_if_absent([usb], guids={2: "bbbb-2222"})
    backup.mark_pointed([usb], guids={2: "bbbb-2222"})  # OGK pointed it, so its absence blocks the uninstall
    host = FakeSetupHost(elevated=True)
    code = run_setup_cli(
        ["remove", "--verify-host", "lab.example.test"],
        platform="win32",
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        doh_blocker=FakeDohBlocker(),
        secret_store=FakeSecretStore(),
        install_dir=tmp_path / "pf",
        data_dir=data_dir,
    )
    assert code == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT dns_backup_unmatched"
    assert len(lines) >= 3
    assert (data_dir / BACKUP_FILENAME).is_file()


def test_t060_service_main_dispatches_setup_subcommand(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from ogk_agent.service.__main__ import main as service_main

    out_dir = tmp_path / "wired_texts"
    code = service_main(
        ["ogk-service", "setup", "texts", "--out", str(out_dir), "--notices", str(REPO)], platform="darwin"
    )
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT ok"
    assert (out_dir / "consent_vi.rtf").is_file()


def test_t060_cli_reconfigures_stdout_and_stderr_to_utf8_before_printing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`setup` CLI must switch stdout and stderr to UTF-8 before emitting any text."""
    events: list[tuple[str, str, str]] = []

    class _FakeStream:
        def __init__(self, name: str) -> None:
            self._name = name
            self.chunks: list[str] = []

        def reconfigure(self, *, encoding: str) -> None:
            events.append((self._name, "reconfigure", encoding))

        def write(self, text: str) -> int:
            events.append((self._name, "write", text))
            self.chunks.append(text)
            return len(text)

        def flush(self) -> None:
            pass

    fake_out = _FakeStream("stdout")
    fake_err = _FakeStream("stderr")
    monkeypatch.setattr("sys.stdout", fake_out)
    monkeypatch.setattr("sys.stderr", fake_err)

    code = run_setup_cli(["nope"], platform="win32")

    assert code == 2
    assert ("stdout", "reconfigure", "utf-8") in events
    assert ("stderr", "reconfigure", "utf-8") in events
    first_write_idx = next(i for i, (_stream, action, _val) in enumerate(events) if action == "write")
    assert events.index(("stdout", "reconfigure", "utf-8")) < first_write_idx
    assert events.index(("stderr", "reconfigure", "utf-8")) < first_write_idx
    lines = [line for line in "".join(fake_out.chunks).splitlines() if line.strip()]
    assert lines[-1] == "RESULT usage"


def test_t060_service_main_still_refuses_install_and_remove(capsys: pytest.CaptureFixture[str]) -> None:
    from ogk_agent.service.__main__ import main as service_main

    for cmd in ("install", "remove"):
        assert service_main(["ogk-service", cmd], platform="win32") == 2
        assert "Install-OgkService.ps1" in capsys.readouterr().err


def test_t060_cli_rejected_preflight_without_data_dir_does_not_create_programdata_ogk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 3: omitting injected data_dir on a rejected preflight leaves ProgramData\\OGK absent."""
    fake_programdata = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(fake_programdata))
    host = FakeSetupHost(elevated=True, accounts={"kid": "admin"})

    code = run_setup_cli(
        ["preflight", "--child", "kid"],
        platform="win32",
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        install_dir=tmp_path / "pf",
    )

    assert code == 1
    assert not (fake_programdata / "OGK").exists()
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert lines[-1] == "RESULT child_is_admin"


def test_t060_cli_structlog_writes_to_stderr_not_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Item 20: only bilingual catalog lines and RESULT reach stdout; structlog goes to stderr."""
    host = FakeSetupHost(elevated=True, accounts={"kid": "standard"})
    code = run_setup_cli(
        ["preflight", "--child", "kid"],
        platform="win32",
        host=host,
        dns_configurator=FakeDnsConfigurator(),
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )

    assert code == 0
    captured = capsys.readouterr()
    out_lines = [line for line in captured.out.splitlines() if line.strip()]
    assert out_lines[-1] == "RESULT ok"
    assert "setup_preflight_ok" not in captured.out
    assert "setup_preflight_ok" in captured.err


def test_t060_cli_logging_does_not_depend_on_an_earlier_structlog_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The setup CLI must set its own processor chain: a chain left by the service's stdlib setup adds `extra`."""
    structlog.configure(
        processors=[structlog.stdlib.add_log_level, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
    )
    code = run_setup_cli(
        ["preflight", "--child", "kid"],
        platform="win32",
        host=FakeSetupHost(elevated=True, accounts={"kid": "standard"}),
        dns_configurator=FakeDnsConfigurator(),
        install_dir=tmp_path / "pf",
        data_dir=tmp_path / "pd",
    )
    assert code == 0
    assert "setup_preflight_ok" in capsys.readouterr().err


def test_t060_cli_logging_keeps_only_allowed_keys(capsys: pytest.CaptureFixture[str]) -> None:
    """Setup logs go through the same privacy filter as the service: a path or user name never reaches stderr."""
    from ogk_agent.setup.cli import _configure_stderr_logging

    _configure_stderr_logging()
    structlog.get_logger().info("setup_probe", code="ok", path="C:\\Users\\kid\\secret")
    err = capsys.readouterr().err
    assert "setup_probe" in err
    assert "code" in err
    assert "secret" not in err


@pytest.mark.parametrize(("lang", "shown"), [("vi", [0]), ("en", [1]), ("xx", [0, 1])])
@pytest.mark.parametrize("step", ["nope", "pair"])
def test_t116_cli_prints_the_language_the_parent_chose(
    capsys: pytest.CaptureFixture[str], step: str, lang: str, shown: list[int]
) -> None:
    """The choice holds for one call only; an unknown language falls back to both."""
    usage = bilingual_message("installer.usage")

    assert run_setup_cli(["--lang", lang, step], platform="win32") == 2
    assert capsys.readouterr().out.splitlines() == [*(usage[index] for index in shown), "RESULT usage"]
    assert run_setup_cli([step], platform="win32") == 2
    assert capsys.readouterr().out.splitlines() == [*usage, "RESULT usage"]
