"""TOTP (RFC 6238: SHA-1, 6 digits, 30 s) and the QR code that carries a new secret (spec T-099 §3.3).

``pyotp`` computes the codes. Its ``verify()`` is not used: it does not say **which** time step
matched, and the caller needs the step to refuse a code that was already used. The QR code is only a
module matrix turned into one SVG path, so the page needs no markup from the server and no external
service sees the secret. Pure functions: no database, no FastAPI.

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

import hmac
import re
from datetime import datetime

import pyotp
import segno

STEP_SEC = 30
WINDOW = 1  # steps accepted on either side of now: a phone clock up to about 30 s off
ISSUER = "OGK"
_CODE = re.compile(r"[0-9]{6}")
_QR_BORDER = 4  # quiet zone the QR standard asks for, in modules


class TotpService:
    """Implements ``application.ports.TotpCodes``."""

    def new_secret(self) -> str:
        """160 random bits as 32 base32 characters (RFC 4226 §4 R6)."""
        return pyotp.random_base32(32)

    def uri(self, secret: str, label: str) -> str:
        """``otpauth://totp/OGK:<label>?…``; the label is the display name, never the email."""
        return pyotp.TOTP(secret).provisioning_uri(name=label, issuer_name=ISSUER)

    def matching_step(self, secret: str, code: str, now: datetime) -> int | None:
        """The time step whose code is ``code``, newest first; None if none in the window matches."""
        if not _CODE.fullmatch(code):
            return None
        totp = pyotp.TOTP(secret)
        current = int(now.timestamp()) // STEP_SEC
        for step in range(current + WINDOW, current - WINDOW - 1, -1):
            if hmac.compare_digest(totp.generate_otp(step), code):
                return step
        return None


def qr_svg_path(text: str) -> tuple[str, int]:
    """``(d, size)``: the dark modules of the QR code as one SVG path in a ``size`` × ``size`` viewBox."""
    matrix = segno.make(text, error="m", micro=False).matrix
    parts: list[str] = []
    for y, row in enumerate(matrix):
        x = 0
        while x < len(row):
            run = x
            while run < len(row) and row[run]:
                run += 1
            if run > x:  # one rectangle per horizontal run of dark modules
                parts.append(f"M{x + _QR_BORDER} {y + _QR_BORDER}h{run - x}v1h-{run - x}z")
            x = run + 1
    return "".join(parts), len(matrix) + 2 * _QR_BORDER
