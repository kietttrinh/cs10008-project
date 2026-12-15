"""A blocked app copied into a folder under %SystemRoot% that the child can write to is still ended.

Why: "protected because it lives under C:\\Windows" is only true for files that the system
owns. A standard user can create files in a few folders there (for example `Tasks` and `Temp`),
and a copy owned by the child must not be immortal. The owner is asked through an injected
reader, so these tests run on any OS (the paths use drive letters).

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import pytest
from ogk_agent.modules.app_guard import SystemPathGuard
from ogk_agent.platform.fake.file_owner import FakeFileOwners

SYSTEM = "S-1-5-18"
ADMINS = "S-1-5-32-544"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
CHILD = "S-1-5-21-1111111111-2222222222-3333333333-1001"

USER_WRITABLE = [
    "C:\\Windows\\Temp\\game.exe",
    "C:\\Windows\\Tasks\\game.exe",
    "C:\\Windows\\tracing\\game.exe",
    "C:\\Windows\\System32\\spool\\drivers\\color\\game.exe",
]


def guard(owners: FakeFileOwners) -> SystemPathGuard:
    return SystemPathGuard(system_root="C:\\Windows", own_roots=["C:\\Program Files\\OGK"], owner_of=owners)


@pytest.mark.parametrize("path", USER_WRITABLE)
def test_f2_2_blocked_copy_owned_by_the_child_in_a_writable_windows_folder_is_not_protected(path: str) -> None:
    assert not guard(FakeFileOwners({}, default=CHILD)).is_protected(path, "game.exe")


@pytest.mark.parametrize("owner", [SYSTEM, ADMINS, TRUSTED_INSTALLER])
def test_f2_2_system_files_stay_protected_when_a_trusted_account_owns_them(owner: str) -> None:
    owners = FakeFileOwners({}, default=owner)
    assert guard(owners).is_protected("C:\\Windows\\System32\\ping.exe", "ping.exe")


def test_f2_2_owner_lookup_failure_keeps_the_image_protected() -> None:
    assert guard(FakeFileOwners({}, default=None)).is_protected("C:\\Windows\\Tasks\\game.exe", "game.exe")


def test_f2_2_child_copy_named_like_a_critical_process_is_not_protected_by_its_name() -> None:
    owners = FakeFileOwners({}, default=CHILD)
    assert not guard(owners).is_protected("C:\\Windows\\Temp\\lsass.exe", "lsass.exe")


def test_f2_2_agent_own_folder_is_protected_whoever_owns_the_file() -> None:
    owners = FakeFileOwners({}, default=CHILD)
    assert guard(owners).is_protected("C:\\Program Files\\OGK\\agent.exe", "agent.exe")


def test_f2_2_without_an_owner_reader_everything_under_the_system_root_stays_protected() -> None:
    plain = SystemPathGuard(system_root="C:\\Windows", own_roots=[])
    assert plain.is_protected("C:\\Windows\\Temp\\game.exe", "game.exe")


@pytest.mark.parametrize(
    "path",
    ["C:\\Windows\\explorer.exe", "C:\\Windows\\System32\\lsass.exe", "C:\\Windows\\SysWOW64\\lsass.exe"],
)
def test_f2_2_critical_process_in_a_standard_system_folder_stays_protected_whoever_owns_it(path: str) -> None:
    # An administrator may have restored the file under a personal account: the name and the folder still protect it.
    owners = FakeFileOwners({}, default=CHILD)
    assert guard(owners).is_protected(path, path.rsplit("\\", 1)[1])
