"""Check the one strict subject check shared by the event recorder and the request service.

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import pytest
from ogk_agent.modules import event_recorder, subjects


@pytest.mark.parametrize("value", ["example.test", "a.b.example.invalid", "xn--abc.example", "a-b.test"])
def test_nt3_strict_host_accepts_plain_lowercase_hostnames(value: str) -> None:
    assert subjects.strict_host(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",  # needs at least one dot
        "Example.test",  # upper case
        "example.test.",  # trailing dot
        "https://example.test",
        "example.test/path",
        "example.test:8080",
        "exa mple.test",
        "example..test",
        "-a.test",
        "caf\u00e9.test",
        "\u212a.test",  # the Kelvin sign lower-cases to a plain ASCII "k", so it must be refused first
        "a" * 64 + ".test",  # label longer than 63
        ("a" * 60 + ".") * 5 + "test",  # whole name longer than 253
        "example.test\n",
    ],
)
def test_nt3_strict_host_rejects_everything_else(value: str) -> None:
    assert subjects.strict_host(value) is None


@pytest.mark.parametrize("value", ["game.exe", "Game.EXE", "my-game_2.exe", "a.b.exe", "a" * 249 + ".exe"])
def test_nt3_strict_exe_accepts_a_bare_exe_name(value: str) -> None:
    assert subjects.strict_exe(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "game",
        "game.com",
        "my game.exe",
        r"C:\Games\game.exe",
        "dir/game.exe",
        "game.exe:stream",
        ".exe",
        "caf\u00e9.exe",
        "game.exe\n",
        "a" * 250 + ".exe",  # 254 characters: longer than the stored subject allows (253)
    ],
)
def test_nt3_strict_exe_rejects_everything_else(value: str) -> None:
    assert subjects.strict_exe(value) is None


def test_nt3_subject_helper_is_shared() -> None:
    # The recorder and the request service must use the very same functions, so they cannot drift.
    assert event_recorder.normalize_domain is subjects.normalize_domain
    assert event_recorder.sanitize_app_name is subjects.sanitize_app_name
    assert subjects.normalize_domain("GAMES.TEsT.") == "games.test"
    assert subjects.sanitize_app_name("Caf\u00e9 Game!!.exe") == "Caf Game.exe"
