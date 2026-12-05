"""Tests for the TLS-skipping allowlist in tools/guards. Owner: SV-Server (shared edit by SV-Client) · Task: T-064.

WHY the three forbidden tokens are built by concatenation below: the edit guard blocks any
source file that contains them literally, and this test file would be blocked too.
"""

import importlib.util
import io
import json
import pathlib
import sys

import pytest

_GUARDS = pathlib.Path(__file__).resolve().parents[1] / "guards"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _GUARDS / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, mod)
    spec.loader.exec_module(mod)
    return mod


guard = _load("pre_edit_guard")
scan = _load("scan_files")

CERT = "CERT_" + "NONE"
HOST = "check_hostname" + " = " + "False"
HOST_SPACED = "check_hostname" + "   =   " + "False"
UNVERIFIED = "_create_" + "unverified_context"
LISTED = "apps/agent/ogk_agent/modules/dns_guard/dot_upstream.py"
EXEMPTIONS = {"files": {LISTED: {CERT: 1, HOST: 1}}}


def _one_entry(counts: dict) -> str:
    """Build allowlist JSON text with a single file entry (keeps the tokens out of the source)."""
    return json.dumps({"files": {"a.py": counts}})


def _key_entry(key: str) -> str:
    """Build allowlist JSON text whose only file key is `key` (with a valid count)."""
    return json.dumps({"files": {key: {CERT: 1}}})


ONE_EACH = f"ctx.verify_mode = ssl.{CERT}\nctx.{HOST}\n"


def test_t064_guard_allows_exact_counts_in_the_listed_file():
    assert guard.tls_violations(LISTED, ONE_EACH, EXEMPTIONS) == []


def test_t064_guard_rejects_a_third_use_in_the_listed_file():
    text = ONE_EACH + f"other.verify_mode = ssl.{CERT}\n"
    msgs = guard.tls_violations(LISTED, text, EXEMPTIONS)
    assert len(msgs) == 1
    assert CERT in msgs[0] and "2 found" in msgs[0] and "1 allowed" in msgs[0]
    text = ONE_EACH + f"other.{HOST}\n"
    msgs = guard.tls_violations(LISTED, text, EXEMPTIONS)
    assert len(msgs) == 1 and "check_hostname" in msgs[0]


def test_t064_guard_rejects_the_token_in_any_other_file():
    msgs = guard.tls_violations("apps/agent/ogk_agent/other.py", ONE_EACH, EXEMPTIONS)
    assert len(msgs) == 2
    assert all("0 allowed" in m for m in msgs)
    # Regex variant: extra spaces around the equals sign are still caught.
    assert guard.tls_violations("x.py", f"ctx.{HOST_SPACED}", EXEMPTIONS)


@pytest.mark.parametrize("path", [LISTED, "other.py"])
def test_t064_guard_rejects_unverified_context_everywhere(path: str):
    # Even a (wrongly written) allowlist entry must not unlock this token.
    msgs = guard.tls_violations(path, f"ssl.{UNVERIFIED}()", EXEMPTIONS)
    assert len(msgs) == 1 and UNVERIFIED in msgs[0]


# A fake repository root, so absolute-path tests do not depend on where the checkout lives.
ROOT = pathlib.PurePosixPath("/work/repo")


@pytest.mark.parametrize(
    "path",
    [
        "apps/agent/ogk_agent/modules/dns_guard/evil_dot_upstream.py",
        "x/" + LISTED + ".bak",
        "xapps/agent/ogk_agent/modules/dns_guard/dot_upstream.py",
        "other/dot_upstream.py",
        # Nested deeper: a suffix match would wrongly accept these, exact equality does not.
        "apps/server/" + LISTED,
        "x/" + LISTED,
        # Dot-dot segments could smuggle a different file past a prefix check.
        "apps/server/../" + LISTED,
    ],
)
def test_t064_guard_relative_path_must_equal_the_key_exactly(path: str):
    assert guard.tls_violations(path, ONE_EACH, EXEMPTIONS, ROOT)


@pytest.mark.parametrize(
    "path",
    [
        "/work/repo/" + LISTED,
        "./" + LISTED,
        LISTED,
    ],
)
def test_t064_guard_path_under_the_root_matches(path: str):
    assert guard.tls_violations(path, ONE_EACH, EXEMPTIONS, ROOT) == []


@pytest.mark.parametrize(
    "path",
    [
        "/other/repo/" + LISTED,  # a different root
        "/work/repo/apps/server/" + LISTED,  # nested deeper under the right root
        "/work/repo/sub/../" + LISTED,  # dot-dot segments
        "/work/repository/" + LISTED,  # root as a string prefix, not a path prefix
        "/" + LISTED,  # absolute but outside the root
    ],
)
def test_t064_guard_absolute_path_outside_the_root_never_matches(path: str):
    assert guard.tls_violations(path, ONE_EACH, EXEMPTIONS, ROOT)


def test_t064_guard_windows_style_paths_are_compared_on_the_root():
    root = pathlib.PureWindowsPath("C:/repo")
    ok = "C:\\repo\\" + LISTED.replace("/", "\\")
    assert guard.tls_violations(ok, ONE_EACH, EXEMPTIONS, root) == []
    other = "C:\\elsewhere\\" + LISTED.replace("/", "\\")
    assert guard.tls_violations(other, ONE_EACH, EXEMPTIONS, root)


def test_t064_guard_default_root_is_the_repository_root():
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    assert guard.GUARD_ROOT == repo_root
    assert guard.tls_violations(str(repo_root / LISTED), ONE_EACH, EXEMPTIONS) == []
    assert guard.tls_violations(str(repo_root / "apps/server" / LISTED), ONE_EACH, EXEMPTIONS)


def test_t064_guard_reports_allowlist_entry_for_missing_file(tmp_path: pathlib.Path):
    msgs = guard.stale_exemptions(tmp_path, EXEMPTIONS)
    assert len(msgs) == 1 and LISTED in msgs[0]
    target = tmp_path / LISTED
    target.parent.mkdir(parents=True)
    target.write_text("# present\n", encoding="utf-8")
    assert guard.stale_exemptions(tmp_path, EXEMPTIONS) == []


def test_t064_guard_loads_missing_file_as_no_exemptions(tmp_path: pathlib.Path):
    assert guard.load_exemptions(tmp_path / "nope.json") == {"files": {}}


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        '{"files": []}',
        '{"files": {"a.py": []}}',
        _one_entry({"CERT_X": 1}),
        _one_entry({CERT: "1"}),
        _one_entry({CERT: -1}),
        _one_entry({CERT: True}),
        _one_entry({UNVERIFIED: 1}),
        _key_entry("/abs/" + LISTED),
        _key_entry("C:/abs/" + LISTED),
        _key_entry("apps/../" + LISTED),
        _key_entry("apps\\agent\\x.py"),
        _key_entry("./" + LISTED),
        _key_entry("apps//agent/x.py"),
        _key_entry(""),
    ],
)
def test_t064_guard_fails_closed_on_invalid_exemptions_json(tmp_path: pathlib.Path, content: str):
    bad = tmp_path / "tls_exemptions.json"
    bad.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="tls_exemptions"):
        guard.load_exemptions(bad)


def test_t064_real_exemptions_file_is_pinned_to_exactly_one_entry():
    # Adding another exemption must force an edit of this test, which reviewers will see.
    expected = {"files": {LISTED: {CERT: 1, HOST: 1}}}
    assert guard.load_exemptions() == expected
    raw = json.loads((_GUARDS / "tls_exemptions.json").read_text(encoding="utf-8"))
    assert raw == expected


def test_t064_scan_files_end_to_end(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]):
    listed = tmp_path / LISTED
    listed.parent.mkdir(parents=True)
    listed.write_text(ONE_EACH, encoding="utf-8")
    other = tmp_path / "other.py"
    other.write_text(f"import ssl\n\nctx.verify_mode = ssl.{CERT}\n", encoding="utf-8")

    assert scan.main([str(listed)], exemptions=EXEMPTIONS, root=tmp_path) == 0
    assert capsys.readouterr().err == ""

    assert scan.main([str(other)], exemptions=EXEMPTIONS, root=tmp_path) == 1
    err = capsys.readouterr().err
    assert f"{other}:3:" in err and CERT in err

    # A stale allowlist entry (file gone) also fails the run.
    listed.unlink()
    assert scan.main([], exemptions=EXEMPTIONS, root=tmp_path) == 1
    assert LISTED in capsys.readouterr().err


def test_t064_scan_files_rejects_a_copy_nested_deeper_than_the_listed_path(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
):
    nested = tmp_path / "apps" / "server" / LISTED
    nested.parent.mkdir(parents=True)
    nested.write_text(ONE_EACH, encoding="utf-8")
    (tmp_path / LISTED).parent.mkdir(parents=True)
    (tmp_path / LISTED).write_text("# real file\n", encoding="utf-8")
    assert scan.main([str(nested)], exemptions=EXEMPTIONS, root=tmp_path) == 1
    assert CERT in capsys.readouterr().err


# --- Infrastructure exclusions are anchored to the repository-relative path ---------------------


@pytest.mark.parametrize(
    "path",
    [
        "tools/guards/pre_edit_guard.py",
        "./tools/guards/anything.py",
        "/work/repo/tools/guards/anything.py",
        "apps/agent/tests/fixtures/forbidden_sample.py",
        "packages/ogk_core/tests/fixtures/forbidden_sample.py",
        "/work/repo/apps/server/tests/fixtures/forbidden_sample.py",
    ],
)
def test_t064_guard_skips_only_real_infrastructure_paths(path: str):
    assert guard.is_skipped(path, ROOT)


@pytest.mark.parametrize(
    "path",
    [
        "apps/server/tools/guards/evil.py",  # the text appears, but not at the repository root
        "/work/repo/apps/agent/tools/guards/evil.py",
        "xtools/guards/evil.py",
        "tools/guards_extra/evil.py",
        "tools/guards/../../apps/server/evil.py",  # dot-dot: never trusted
        "/other/repo/tools/guards/evil.py",  # absolute path outside the root
        "apps/agent/ogk_agent/tests/fixtures/forbidden_evil.py",  # a production subtree with that spelling
        "apps/agent/tests/fixtures/allowed_evil.py",
        "xapps/agent/tests/fixtures/forbidden_evil.py",
    ],
)
def test_t064_guard_does_not_skip_a_path_that_merely_contains_the_text(path: str):
    assert not guard.is_skipped(path, ROOT)


def test_t064_guard_skip_check_handles_windows_paths():
    root = pathlib.PureWindowsPath("C:/repo")
    assert guard.is_skipped("C:\\repo\\tools\\guards\\x.py", root)
    assert not guard.is_skipped("C:\\repo\\apps\\server\\tools\\guards\\x.py", root)


@pytest.mark.parametrize(
    "path",
    [
        "C:\\repo\\tools\\guards\\x.py",
        "c:\\repo\\tools\\guards\\x.py",  # lower-case drive letter
        "c:/repo/tools/guards/x.py",
        "C:\\REPO\\tools\\guards\\x.py",  # the root prefix of a Windows path is case-insensitive
    ],
)
def test_t064_guard_windows_drive_and_root_prefix_ignore_case(path: str):
    root = pathlib.PureWindowsPath("C:/repo")
    assert guard.is_skipped(path, root)


@pytest.mark.parametrize(
    "path",
    [
        "D:\\repo\\tools\\guards\\x.py",  # a different drive
        "d:/repo/tools/guards/x.py",
        "C:\\repository\\tools\\guards\\x.py",  # string prefix, not a path prefix
        "C:\\repo\\Tools\\guards\\x.py",  # below the root everything stays case-sensitive
        "C:\\repo\\apps\\server\\tools\\guards\\x.py",
    ],
)
def test_t064_guard_windows_other_drive_or_case_below_root_is_not_skipped(path: str):
    root = pathlib.PureWindowsPath("C:/repo")
    assert not guard.is_skipped(path, root)


def test_t064_guard_windows_lower_case_drive_still_matches_the_allowlist_key():
    root = pathlib.PureWindowsPath("C:/repo")
    listed = "c:\\repo\\" + LISTED.replace("/", "\\")
    assert guard.tls_violations(listed, ONE_EACH, EXEMPTIONS, root) == []
    other_drive = "d:\\repo\\" + LISTED.replace("/", "\\")
    assert guard.tls_violations(other_drive, ONE_EACH, EXEMPTIONS, root)


def test_t064_guard_posix_prefix_stays_case_sensitive():
    assert not guard.is_skipped("/Work/repo/tools/guards/x.py", ROOT)
    assert guard.tls_violations("/WORK/repo/" + LISTED, ONE_EACH, EXEMPTIONS, ROOT)


def test_t064_scan_files_still_scans_a_nested_tools_guards_directory(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
):
    nested = tmp_path / "apps" / "server" / "tools" / "guards" / "evil.py"
    nested.parent.mkdir(parents=True)
    nested.write_text(f"ctx.verify_mode = ssl.{CERT}\n", encoding="utf-8")
    real = tmp_path / "tools" / "guards" / "own.py"
    real.parent.mkdir(parents=True)
    real.write_text(f"PATTERN = '{CERT}'\n", encoding="utf-8")
    assert scan.main([str(nested)], exemptions={"files": {}}, root=tmp_path) == 1
    assert CERT in capsys.readouterr().err
    assert scan.main([str(real)], exemptions={"files": {}}, root=tmp_path) == 0


def _run_hook(monkeypatch: pytest.MonkeyPatch, file_path: str, content: str) -> int:
    payload = json.dumps({"tool_input": {"file_path": file_path, "content": content}})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    return guard.main()


def test_t064_edit_hook_blocks_a_nested_tools_guards_directory(monkeypatch: pytest.MonkeyPatch):
    body = f"ctx.verify_mode = ssl.{CERT}\n"
    nested = str(guard.GUARD_ROOT / "apps" / "server" / "tools" / "guards" / "evil.py")
    own = str(guard.GUARD_ROOT / "tools" / "guards" / "own.py")
    assert _run_hook(monkeypatch, nested, body) == 2
    assert _run_hook(monkeypatch, own, body) == 0


# --- Whole-file scan requires the exact count; the edit hook keeps the upper bound ------------------

ONLY_CERT = f"ctx.verify_mode = ssl.{CERT}\n"


def test_t064_scan_files_reports_a_stale_allowance(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]):
    listed = tmp_path / LISTED
    listed.parent.mkdir(parents=True)
    listed.write_text(ONLY_CERT, encoding="utf-8")  # the hostname check was removed, the allowance remains
    assert scan.main([str(listed)], exemptions=EXEMPTIONS, root=tmp_path) == 1
    err = capsys.readouterr().err
    assert f"{listed}:1:" in err
    assert "check_hostname" in err and "1 allowed" in err and "0 found" in err and "lower the count" in err


def test_t064_scan_files_accepts_equality_and_a_zero_allowance(tmp_path: pathlib.Path):
    listed = tmp_path / LISTED
    listed.parent.mkdir(parents=True)
    listed.write_text(ONE_EACH, encoding="utf-8")
    assert scan.main([str(listed)], exemptions=EXEMPTIONS, root=tmp_path) == 0
    listed.write_text(ONLY_CERT, encoding="utf-8")
    only_cert = {"files": {LISTED: {CERT: 1, HOST: 0}}}
    assert scan.main([str(listed)], exemptions=only_cert, root=tmp_path) == 0


def test_t064_scan_files_still_rejects_more_than_allowed(tmp_path: pathlib.Path):
    listed = tmp_path / LISTED
    listed.parent.mkdir(parents=True)
    listed.write_text(ONE_EACH + f"other.{HOST}\n", encoding="utf-8")
    assert scan.main([str(listed)], exemptions=EXEMPTIONS, root=tmp_path) == 1


def test_t064_edit_hook_fragment_check_keeps_the_upper_bound_only():
    # An edit fragment may hold fewer tokens than the whole file, so "fewer" is fine there.
    assert guard.tls_violations(LISTED, ONLY_CERT, EXEMPTIONS) == []
    assert guard.tls_violations(LISTED, "x = 1\n", EXEMPTIONS) == []


def test_t064_real_allowlist_passes_on_the_real_tree(capsys: pytest.CaptureFixture[str]):
    real = guard.GUARD_ROOT / LISTED
    assert real.is_file()
    assert scan.main([str(real)]) == 0
    assert capsys.readouterr().err == ""
