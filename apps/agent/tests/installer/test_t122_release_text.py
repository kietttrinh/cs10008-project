"""T-122: text checks of the licence lines in `ogk.iss` and of the release workflow.

Owner: SV-Client · Task: T-122
"""

from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
ISS = (REPO / "apps" / "agent" / "installer" / "ogk.iss").read_text(encoding="utf-8-sig")
WORKFLOW = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")


def _files_lines() -> list[str]:
    files = ISS.split("[Files]", 1)[1].split("[UninstallDelete]", 1)[0]
    return [line for line in files.splitlines() if line.startswith("Source:")]


def test_f6_iss_installs_the_licences() -> None:
    lines = [line for line in _files_lines() if r'DestDir: "{app}\licenses"' in line]
    assert any(r'Source: "..\..\..\licenses\*"' in line for line in lines)
    assert any(r'Source: "..\..\..\LICENSE"' in line and 'DestName: "OGK-LICENSE.txt"' in line for line in lines)
    assert all("skipifsourcedoesntexist" not in line for line in lines)  # a missing licence must stop ISCC


def test_f6_release_workflow_uses_build_py() -> None:
    sync = WORKFLOW.index("uv sync --locked --all-packages --extra build --extra tray")
    built = WORKFLOW.index("uv run --no-sync python apps/agent/installer/build.py")
    released = WORKFLOW.index("gh release create")
    assert sync < built < released
    commands = [line for line in WORKFLOW.splitlines() if not line.lstrip().startswith("#")]
    assert not any("pyinstaller" in line.lower() or "iscc" in line.lower() for line in commands)
    assert "--skip-tray" not in WORKFLOW


def test_f6_release_workflow_uploads_the_installer_and_its_checksum() -> None:
    release = next(line for line in WORKFLOW.splitlines() if "gh release create" in line)
    assert "dist/OGK-Setup.exe " in release
    assert "dist/OGK-Setup.exe.sha256" in release
    assert "installer/Output" not in WORKFLOW


def test_f6_a_manual_run_never_publishes() -> None:
    assert "workflow_dispatch" in WORKFLOW
    publish = WORKFLOW.split("- name: GitHub Release", 1)[1]
    assert "if: github.event_name == 'push'" in publish
