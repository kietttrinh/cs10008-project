"""The parent's display name rule (spec T-085 §3.6, NT4), shared by the server and the agent.

The display name becomes ``set_by.display`` in every signed policy, and the child reads it ("Rule
set by Mẹ"). A name that is invisible, or that looks like the system, would break NT4. The rule is
an **allowlist**: plain Latin letters with only the eight Vietnamese combining marks, ``Đ``/``đ``,
ASCII digits, the space and ``& - ' . ( )``. Letters of other scripts (Cyrillic ``О``, Greek ``Ο``),
hidden or format characters and overlay marks are refused without any confusables data file. The
Unicode stability policy keeps these decompositions fixed, so every Python version agrees.

Standard library only (``unicodedata``): ``ogk_core`` must stay free of server and agent imports.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import unicodedata
from typing import Literal

MAX_LEN = 32  # code points after NFC
MAX_MARKS_PER_LETTER = 2  # Vietnamese needs at most 2 ("ệ" = e + dot below + circumflex)

# huyền, sắc, circumflex (â ê ô), ngã, breve (ă), hỏi, horn (ơ ư), nặng
VIETNAMESE_MARKS = frozenset("\u0300\u0301\u0302\u0303\u0306\u0309\u031b\u0323")
PUNCTUATION = frozenset("&-'.()")
RESERVED = ("ogk", "system", "hethong")
# Digits that read as a letter of a reserved word ("Sys7em", "H3th0ng"). Only letters that occur in
# a reserved word count (no "4"/"a", "8"/"b"). "9"/"g" is left out on purpose (review #145 round 2):
# it refused ordinary names such as "Bố 9 Khoa" ("bo9khoa" holds "ogk"), at the cost of "H3th0n9".
_DIGIT_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"})
_ASCII_LETTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_ASCII_DIGITS = frozenset("0123456789")

ErrorCode = Literal["invalid", "reserved"]


class DisplayNameError(ValueError):
    """``code`` is ``invalid`` (shape or characters) or ``reserved`` (looks like the system)."""

    def __init__(self, code: ErrorCode) -> None:
        super().__init__(code)
        self.code: ErrorCode = code


def validate_display_name(value: str) -> str:
    """The stored form (NFC) of an acceptable display name; raises ``DisplayNameError`` otherwise."""
    if not isinstance(value, str):
        raise DisplayNameError("invalid")
    name = unicodedata.normalize("NFC", value)
    if not 1 <= len(name) <= MAX_LEN or name != name.strip(" ") or "  " in name:
        raise DisplayNameError("invalid")
    if not all(_allowed(ch) for ch in name) or not any(ch.isalnum() for ch in name):
        raise DisplayNameError("invalid")
    if _too_many_marks(unicodedata.normalize("NFD", name)):
        raise DisplayNameError("invalid")
    if any(word in _skeleton(name) for word in RESERVED):
        raise DisplayNameError("reserved")
    return name


def _allowed(ch: str) -> bool:
    """One NFC character: a Latin letter with Vietnamese marks only, Đ/đ, a digit, space or punctuation."""
    if ch in _ASCII_DIGITS or ch == " " or ch in PUNCTUATION or ch in "Đđ":
        return True
    decomposed = unicodedata.normalize("NFD", ch)
    return decomposed[0] in _ASCII_LETTERS and all(mark in VIETNAMESE_MARKS for mark in decomposed[1:])


def _too_many_marks(decomposed: str) -> bool:
    run = 0
    for ch in decomposed:
        run = run + 1 if unicodedata.combining(ch) else 0
        if run > MAX_MARKS_PER_LETTER:
            return True
    return False


def _skeleton(name: str) -> str:
    """Marks removed, đ → d, casefold, digit lookalikes mapped, spaces and punctuation removed."""
    bare = "".join(ch for ch in unicodedata.normalize("NFD", name) if not unicodedata.combining(ch))
    bare = bare.replace("Đ", "d").replace("đ", "d").casefold().translate(_DIGIT_LOOKALIKES)
    return "".join(ch for ch in bare if ch != " " and ch not in PUNCTUATION)
