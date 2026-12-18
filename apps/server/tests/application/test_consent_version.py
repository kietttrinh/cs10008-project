"""CONSENT_VERSION follows PRIVACY.md (Decree 13/2023, spec T-050 §3).

A parent's pairing consent names the version of the privacy notice they saw. If PRIVACY.md
changes and the version does not, a parent could "consent" to text they never read.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from ogk_server.application.enroll import CONSENT_VERSION

PRIVACY = Path(__file__).resolve().parents[4] / "PRIVACY.md"

# SHA-256 of PRIVACY.md (LF line endings) for each consent version. When PRIVACY.md changes: bump
# CONSENT_VERSION in application/enroll.py to the date of the change and add its hash here.
PRIVACY_SHA256 = {
    "2026-12-17": "a0a6e7ef1f82531edef7929e9e370e0467fee1f87266b38fdadd2588fd52d124",  # pragma: allowlist secret
    "2026-12-18": "c7cbefd6fb8c6b435d5a94c876d4c2b9deb1e2cfcb28409969c35df1a741bb80",  # pragma: allowlist secret
    "2026-12-18-t049": "32d1d0322030a7288ad2243a7792c5d7ae6137ccfa34d7e83d0fe654f18e6bf4",  # pragma: allowlist secret
}


def test_consent_version_matches_privacy_md() -> None:
    text = PRIVACY.read_bytes().replace(b"\r\n", b"\n")  # a Windows checkout must give the same hash
    assert hashlib.sha256(text).hexdigest() == PRIVACY_SHA256.get(CONSENT_VERSION), (
        "PRIVACY.md changed: bump CONSENT_VERSION (application/enroll.py) and add the new hash here"
    )
