"""Recovery codes and the code field (spec T-099). Owner: SV-Server · Task: T-099."""

from __future__ import annotations

import hashlib
import re

import pytest
from ogk_server.application.recovery_codes import new_recovery_codes, normalise_code, recovery_code_hash


def test_f5_ten_distinct_recovery_codes_of_80_bits() -> None:
    codes = new_recovery_codes()
    assert len(set(codes)) == 10
    assert all(re.fullmatch(r"([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}", code) for code in codes)


@pytest.mark.parametrize(
    ("typed", "canonical"),
    [
        ("123456", "123456"),
        (" 123 456 ", "123456"),
        ("7k2m-q9xd-4rta-w8hn", "7K2MQ9XD4RTAW8HN"),
        ("7K2M Q9XD 4RTA W8HN", "7K2MQ9XD4RTAW8HN"),
        ("OILO-0000-0000-0000", "0110000000000000"),
        ("12345", None),
        ("1234567", None),
        ("7K2M-Q9XD-4RTA-W8H", None),
        ("7K2M-Q9XD-4RTA-W8HU", None),
        ("", None),
    ],
)
def test_f5_code_field_takes_both_kinds(typed: str, canonical: str | None) -> None:
    assert normalise_code(typed) == canonical


def test_f5_recovery_code_hash_ignores_the_layout() -> None:
    expected = hashlib.sha256(b"7K2MQ9XD4RTAW8HN").hexdigest()
    assert recovery_code_hash("7k2m-q9xd-4rta-w8hn") == recovery_code_hash("7K2MQ9XD4RTAW8HN") == expected
