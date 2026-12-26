"""Password rules of signup and reset (spec T-085 §3.5).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import pytest
from ogk_server.application.password_rules import (
    PASSWORD_MAX,
    PASSWORD_MIN,
    PasswordRuleError,
    check_new_password,
)

EMAIL = "lan@example.test"


def test_f5_password_rules_accept_a_long_enough_password() -> None:
    check_new_password("correct horse", email=EMAIL, display_name="Mẹ")


@pytest.mark.parametrize("password", ["a" * (PASSWORD_MIN - 1), "a" * (PASSWORD_MAX + 1), ""])
def test_f5_password_rules_refuse_length(password: str) -> None:
    with pytest.raises(PasswordRuleError) as caught:
        check_new_password(password, email=EMAIL, display_name="Mẹ")
    assert caught.value.code == "password_length"


def test_f5_password_rules_bounds_are_inclusive() -> None:
    check_new_password("a" * PASSWORD_MIN, email=EMAIL, display_name="Mẹ")
    check_new_password("a" * PASSWORD_MAX, email=EMAIL, display_name="Mẹ")


@pytest.mark.parametrize(
    "password",
    [
        "lan@example.test",
        "LAN@EXAMPLE.TEST",
        "lanlanlanlan",  # local part of a longer email below
        "Bố mẹ yêu con",
        "BỐ MẸ YÊU CON",
    ],
)
def test_f5_password_rules_refuse_email_local_part_or_name(password: str) -> None:
    email = "lanlanlanlan@example.test" if password.startswith("lanlan") else EMAIL
    with pytest.raises(PasswordRuleError) as caught:
        check_new_password(password, email=email, display_name="Bố mẹ yêu con")
    assert caught.value.code == "password_same"


def test_f5_signup_keeps_password_spaces() -> None:
    """Leading and trailing spaces are part of the password: never stripped, so they count."""
    check_new_password("  ten chars ", email=EMAIL, display_name="Mẹ")
    with pytest.raises(PasswordRuleError):
        check_new_password(" " * 3 + "short", email=EMAIL, display_name="Mẹ")
