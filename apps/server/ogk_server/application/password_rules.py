"""Rules for a password chosen at signup or at reset (spec T-085 §3.5).

10–128 characters, any characters, stored exactly as typed (never stripped or normalised), no
composition rules. Refused if it equals (casefold) the normalised email, its local part or the
display name. The length of 10 is the course baseline (01 F5, 04 STRIDE row S). The rules run
before Argon2, so a refused password costs no hashing and leaves the link unused.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import unicodedata
from typing import Literal

from ogk_server.application.emails import normalise_email

PASSWORD_MIN = 10
PASSWORD_MAX = 128

RuleCode = Literal["password_length", "password_same"]


class PasswordRuleError(ValueError):
    """422 with ``code`` ``password_length`` or ``password_same``; the value is never echoed."""

    def __init__(self, code: RuleCode) -> None:
        super().__init__(code)
        self.code: RuleCode = code


def check_new_password(password: str, *, email: str, display_name: str) -> None:
    """Raise ``PasswordRuleError`` if ``password`` breaks a rule; ``email`` in any spelling."""
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise PasswordRuleError("password_length")
    normalised = normalise_email(email)
    forbidden = {normalised, normalised.split("@", 1)[0], _fold(display_name)}
    if _fold(password) in forbidden:
        raise PasswordRuleError("password_same")


def _fold(text: str) -> str:
    return unicodedata.normalize("NFC", text).casefold()
