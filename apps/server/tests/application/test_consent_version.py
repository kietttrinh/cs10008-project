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
    "2026-12-19": "9f968bc781bc435fdaf050ba12d93eb3a30b6cfd373465d344ebf7b72a95b6a7",  # pragma: allowlist secret
    "2026-12-20": "2df8721cf6a2168327a833ca41e9788003c0045370aeb92a14af33338b58acb4",  # pragma: allowlist secret
    "2026-12-21": "c2829fbf2878cf9d54fc7080280a242660c4fa30b7979a10402398665ed44633",  # pragma: allowlist secret
}


def test_consent_version_matches_privacy_md() -> None:
    text = PRIVACY.read_bytes().replace(b"\r\n", b"\n")  # a Windows checkout must give the same hash
    assert hashlib.sha256(text).hexdigest() == PRIVACY_SHA256.get(CONSENT_VERSION), (
        "PRIVACY.md changed: bump CONSENT_VERSION (application/enroll.py) and add the new hash here"
    )


def test_consent_version_is_the_newest_pin() -> None:
    """A text change takes a new, later version: re-pinning an old one would let an old consent pass."""
    assert max(PRIVACY_SHA256) == CONSENT_VERSION
