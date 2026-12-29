"""CONSENT_VERSION is computed from PRIVACY.md (Decree 356/2025 Art. 6; spec T-050 §3, T-105).

The pairing consent names one exact text of PRIVACY.md. The label is derived from the file, so a
PR that edits PRIVACY.md changes it without touching any code, and it cannot drift from the text
the server runs with.

Owner: SV-Server · Task: T-050, T-105, T-124
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
from ogk_server.application.enroll import CONSENT_VERSION, PRIVACY_FILE, consent_version_of, load_consent_version
from ogk_server.auth.sessions import MFA_COOKIE, SESSION_COOKIE

REPO_PRIVACY = Path(__file__).resolve().parents[4] / "PRIVACY.md"

# Date labels used before T-105, already stored in audit rows (`device.enroll_code_issued`): the
# full SHA-256 of the PRIVACY.md (LF) each one named. Frozen history: never add to it, so editing
# PRIVACY.md never touches this file. To read the text of a label, hash `git log -- PRIVACY.md`.
LEGACY_CONSENT_LABELS = {
    "2026-12-17": "a0a6e7ef1f82531edef7929e9e370e0467fee1f87266b38fdadd2588fd52d124",  # pragma: allowlist secret
    "2026-12-18": "c7cbefd6fb8c6b435d5a94c876d4c2b9deb1e2cfcb28409969c35df1a741bb80",  # pragma: allowlist secret
    "2026-12-19": "9f968bc781bc435fdaf050ba12d93eb3a30b6cfd373465d344ebf7b72a95b6a7",  # pragma: allowlist secret
    "2026-12-20": "2df8721cf6a2168327a833ca41e9788003c0045370aeb92a14af33338b58acb4",  # pragma: allowlist secret
    "2026-12-22": "b64feb3655ab0e26129ac6306e6c4e852b8c47e7c81c2d32b90474f427d27b5f",  # pragma: allowlist secret
    "2026-12-23": "e5d02703a95bd879457d5ede8bab89d96e0d5448176f20c3942d776e2f7f9ab0",  # pragma: allowlist secret
}


@pytest.mark.parametrize("path", [REPO_PRIVACY, REPO_PRIVACY.parent / "docs" / "en" / "PRIVACY.md"])
def test_f5_privacy_names_the_real_session_cookies(path: Path) -> None:
    """A renamed cookie must not leave PRIVACY.md naming one that no longer exists (T-124)."""
    text = path.read_text(encoding="utf-8")
    assert f"`{SESSION_COOKIE}`" in text and f"`{MFA_COOKIE}`" in text


def test_f5_consent_version_is_privacy_hash() -> None:
    expected = hashlib.sha256(REPO_PRIVACY.read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:16]
    assert PRIVACY_FILE == REPO_PRIVACY
    assert CONSENT_VERSION == expected
    assert re.fullmatch(r"[0-9a-f]{16}", CONSENT_VERSION)  # within the route's 32-character limit


def test_f5_consent_version_ignores_line_endings() -> None:
    assert consent_version_of(b"line one\r\nline two\r\n") == consent_version_of(b"line one\nline two\n")


def test_f5_consent_version_changes_with_content() -> None:
    assert consent_version_of(b"keeps 90 days") != consent_version_of(b"keeps 91 days")


def test_f5_consent_version_missing_file_fails(tmp_path: Path) -> None:
    missing = tmp_path / "PRIVACY.md"
    with pytest.raises(FileNotFoundError, match=r"PRIVACY\.md"):
        load_consent_version(missing)


def test_f5_load_consent_version_reads_the_file(tmp_path: Path) -> None:
    notice = tmp_path / "PRIVACY.md"
    notice.write_bytes(b"# notice\r\n")
    assert load_consent_version(notice) == consent_version_of(b"# notice\n")


def test_f5_legacy_consent_labels_are_frozen() -> None:
    assert len(LEGACY_CONSENT_LABELS) == 6  # history only: a new PRIVACY.md text gets a computed label
    assert all(re.fullmatch(r"2026-12-\d\d", label) for label in LEGACY_CONSENT_LABELS)
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in LEGACY_CONSENT_LABELS.values())
    assert CONSENT_VERSION not in LEGACY_CONSENT_LABELS  # an old page's date label gets 409, never a code
