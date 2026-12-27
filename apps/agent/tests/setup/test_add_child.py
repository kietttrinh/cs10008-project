"""`setup add-child`: ask the running service to add a child (T-109 stage 2).

The service is a stand-in here: the `sleep` hook answers the request file as the service would.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

import pytest
from ogk_agent.platform.fake.setup_host import FakeSetupHost
from ogk_agent.platform.setup_ports import ServiceInfo
from ogk_agent.service.profile_requests import REQUEST_FILENAME, RESULT_FILENAME
from ogk_agent.setup.add_child import run_add_child
from ogk_agent.setup.cli import run_setup_cli
from ogk_agent.setup.result import StepResult
from ogk_agent.setup.texts import bilingual_message
from ogk_agent.store.profiles import ProfileStore

_CODE = "K7QM-2XPA"
_ACCOUNT = "second-fixture"
_SID = "S-1-5-21-1-2-3-1002"
_FIRST_SID = "S-1-5-21-1-2-3-1001"


class _Pc:
    """A PC paired by code, with a running service and a second Standard account."""

    def __init__(self, root: Path, *, paired: bool = True, state: str = "RUNNING") -> None:
        self.data, self.install = root / "data", root / "install"
        self.data.mkdir()
        self.code_file = root / "code.txt"
        self.code_file.write_text(_CODE, encoding="utf-8")
        self.host = FakeSetupHost(
            accounts={_ACCOUNT: "standard"},
            account_sids={_ACCOUNT: _SID},
            service=ServiceInfo(exists=True, state=state, bin_path=str(self.install / "ogk-service/ogk-service.exe")),
        )
        config = f'device_id = "{uuid4()}"\nchild_id = "{uuid4()}"\n' if paired else f'child_id = "{uuid4()}"\n'
        (self.data / "config.toml").write_text(config, encoding="utf-8")
        self.profiles = ProfileStore(self.data / "profiles.json")
        if paired:
            self.profiles.bind(_FIRST_SID, uuid4())
        self.now = 0.0
        self.seen: list[dict[str, str]] = []

    def run(self, service: Callable[[dict[str, str]], dict[str, object] | None] = lambda _: None) -> StepResult:
        """Run the step; `service` sees each request once and returns the result to write."""

        def sleep(seconds: float) -> None:
            self.now += seconds
            path = self.data / REQUEST_FILENAME
            if not path.exists() or self.seen:
                return
            request = json.loads(path.read_bytes())
            self.seen.append(request)
            if (answer := service(request)) is not None:
                (self.data / RESULT_FILENAME).write_text(json.dumps(answer), encoding="utf-8")

        return run_add_child(
            host=self.host,
            child_account=_ACCOUNT,
            install_dir=self.install,
            data_dir=self.data,
            code_file=self.code_file,
            monotonic=lambda: self.now,
            sleep=sleep,
        )

    def leftovers(self) -> list[str]:
        return [path.name for path in self.data.iterdir() if path.name.startswith("add_child")]


def _answers(result: str, **extra: object) -> Callable[[dict[str, str]], dict[str, object]]:
    return lambda request: {"id": request["id"], "result": result, **extra}


def test_add_child_hands_the_request_to_the_service_and_cleans_up(tmp_path: Path) -> None:
    pc = _Pc(tmp_path)
    result = pc.run(_answers("ok"))
    assert (result.exit_code, result.result_code) == (0, "ok")
    assert pc.seen[0]["sid"] == _SID and pc.seen[0]["code"] == "K7QM2XPA"
    assert set(pc.seen[0]) == {"id", "sid", "code"}
    assert pc.leftovers() == [] and not pc.code_file.exists()
    # The data folder is already hardened and hardening again would loosen `secrets`.
    assert pc.host.hardened_dirs == [] and pc.host.locked_secrets_dirs == []


@pytest.mark.parametrize(
    "code",
    ["code_not_found", "code_used", "code_expired", "code_malformed", "too_many_tries", "unreachable", "untrusted",
     "server_error", "outcome_unknown", "account_mapped", "profile_limit", "not_supported"],
)  # fmt: skip
def test_add_child_prints_the_pairing_text_of_each_result(tmp_path: Path, code: str) -> None:
    result = _Pc(tmp_path).run(_answers(code, seconds=9))
    assert (result.exit_code, result.result_code, result.message_key) == (1, code, f"installer.pair.{code}")
    assert result.params == ({"seconds": 9} if code == "too_many_tries" else {})
    assert all(line for line in bilingual_message(result.message_key, **result.params))


def test_add_child_times_out_as_outcome_unknown_after_45_seconds(tmp_path: Path) -> None:
    pc = _Pc(tmp_path)
    assert pc.run().result_code == "outcome_unknown"
    assert 45 <= pc.now < 46 and pc.leftovers() == []


def test_add_child_ignores_the_result_of_another_request(tmp_path: Path) -> None:
    pc = _Pc(tmp_path)
    assert pc.run(lambda _: {"id": "0" * 32, "result": "ok"}).result_code == "outcome_unknown"


def test_add_child_reports_ok_when_the_account_was_bound_but_the_answer_is_late(tmp_path: Path) -> None:
    pc = _Pc(tmp_path)

    def bind_and_stay_silent(_: dict[str, str]) -> None:
        pc.profiles.bind(_SID, uuid4())

    assert pc.run(bind_and_stay_silent).result_code == "ok"


def test_f4_1_mapped_account_is_refused_before_the_code_is_used(tmp_path: Path) -> None:
    pc = _Pc(tmp_path)
    pc.profiles.bind(_SID, uuid4())
    assert pc.run(_answers("ok")).result_code == "account_mapped"
    assert pc.seen == [] and pc.leftovers() == [] and not pc.code_file.exists()


@pytest.mark.parametrize(
    ("broken", "expected"),
    [
        ("developer_bundle", "pair_first"),
        ("pending", "pair_first"),
        ("stopped", "service_not_running"),
        ("not_elevated", "not_elevated"),
        ("admin", "child_is_admin"),
        ("code", "code_malformed"),
    ],
)
def test_add_child_refuses_before_asking_the_service(tmp_path: Path, broken: str, expected: str) -> None:
    pc = _Pc(tmp_path, paired=broken != "developer_bundle", state="STOPPED" if broken == "stopped" else "RUNNING")
    if broken == "pending":
        (pc.data / "provision.pending").write_bytes(b"x")
    if broken == "not_elevated":
        pc.host.elevated = False
    if broken == "admin":
        pc.host.accounts[_ACCOUNT] = "admin"
    if broken == "code":
        pc.code_file.write_text("nope", encoding="utf-8")
    result = pc.run(_answers("ok"))
    assert (result.exit_code, result.result_code) == (1, expected)
    assert pc.seen == [] and pc.leftovers() == [] and not pc.code_file.exists()
    if expected in {"pair_first", "service_not_running"}:
        assert result.params == {"code": expected}


@pytest.mark.parametrize("extra", [[], ["--unknown"]], ids=["windows-only", "usage"])
def test_add_child_cli_removes_both_private_files_on_every_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    child, code = tmp_path / "child", tmp_path / "code"
    child.write_text(_ACCOUNT, encoding="utf-8")
    code.write_text(_CODE, encoding="utf-8")
    argv = ["add-child", f"--child={child}", "--code-file", str(code), *extra]
    assert run_setup_cli(argv, platform="darwin") == 2
    output = capsys.readouterr()
    assert not child.exists() and not code.exists()
    assert _CODE not in output.out + output.err


def test_f4_5_add_child_code_never_in_output_or_logs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pc = _Pc(tmp_path)
    pc.code_file.unlink()
    child = tmp_path / "child"
    child.write_text(_ACCOUNT, encoding="utf-8")
    pc.code_file.write_text(_CODE, encoding="utf-8")
    pc.host.service = ServiceInfo(exists=True, state="STOPPED", bin_path=pc.host.service.bin_path)
    argv = ["add-child", "--child", str(child), "--code-file", str(pc.code_file)]
    assert run_setup_cli(argv, host=pc.host, data_dir=pc.data, install_dir=pc.install) == 1
    output = capsys.readouterr()
    assert output.out.rstrip().endswith("RESULT service_not_running")
    assert "K7QM" not in output.out + output.err and _ACCOUNT not in output.out + output.err
