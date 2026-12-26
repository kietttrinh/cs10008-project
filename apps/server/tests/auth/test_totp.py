"""TOTP codes, the provisioning URI and the QR path (spec T-099). Owner: SV-Server · Task: T-099."""

from __future__ import annotations

import base64
import re
from datetime import UTC, datetime, timedelta

import pytest
import segno
from ogk_server.auth.totp import TotpService, qr_svg_path

RFC_KEY = base64.b32encode(b"12345678901234567890").decode()  # RFC 6238 appendix B, SHA-1
TOTP = TotpService()


@pytest.mark.parametrize(
    ("unix", "code"),
    [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037")],
)
def test_f5_totp_matches_the_rfc_6238_vectors(unix: int, code: str) -> None:
    now = datetime.fromtimestamp(unix, tz=UTC)
    assert TOTP.matching_step(RFC_KEY, code, now) == unix // 30


@pytest.mark.parametrize(("offset", "accepted"), [(-60, False), (-30, True), (0, True), (30, True), (60, False)])
def test_f5_totp_accepts_one_step_either_side(offset: int, accepted: bool) -> None:
    now = datetime.fromtimestamp(1111111111, tz=UTC)  # "050471" belongs to this step
    step = TOTP.matching_step(RFC_KEY, "050471", now + timedelta(seconds=offset))
    assert step == (1111111111 // 30 if accepted else None)


@pytest.mark.parametrize("code", ["", "05047", "0504711", "05047a", "٠٥٠٤٧١", "050471\n"])
def test_f5_totp_refuses_anything_but_six_ascii_digits(code: str) -> None:
    assert TOTP.matching_step(RFC_KEY, code, datetime.fromtimestamp(1111111111, tz=UTC)) is None


def test_f5_totp_secret_is_160_random_bits() -> None:
    first, second = TOTP.new_secret(), TOTP.new_secret()
    assert first != second
    assert len(base64.b32decode(first)) == 20


def test_f5_totp_uri_carries_the_display_name_and_issuer() -> None:
    uri = TOTP.uri(RFC_KEY, "Mẹ Lan")
    assert uri.startswith("otpauth://totp/OGK:M%E1%BA%B9%20Lan?")
    assert f"secret={RFC_KEY}" in uri and "issuer=OGK" in uri


def test_f5_totp_qr_path_draws_exactly_the_dark_modules() -> None:
    uri = TOTP.uri(RFC_KEY, "Mẹ Lan")
    path, size = qr_svg_path(uri)
    matrix = segno.make(uri, error="m", micro=False).matrix
    assert size == len(matrix) + 8
    drawn = {
        (int(x) + i, int(y))
        for x, y, width in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\d+z", path)
        for i in range(int(width))
    }
    assert drawn == {(x + 4, y + 4) for y, row in enumerate(matrix) for x, dark in enumerate(row) if dark}
    assert re.fullmatch(r"[Mhvz0-9 -]+", path)  # safe in an SVG attribute
