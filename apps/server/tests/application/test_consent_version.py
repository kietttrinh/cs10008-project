"""CONSENT_VERSION is computed from PRIVACY.md (Decree 13/2023; spec T-050 §3, T-105).

The pairing consent names one exact text of PRIVACY.md. The label is derived from the file, so a
PR that edits PRIVACY.md changes it without touching any code, and it cannot drift from the text
the server runs with.

Owner: SV-Server · Task: T-050, T-105
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
from ogk_server.application.enroll import CONSENT_VERSION, PRIVACY_FILE, consent_version_of, load_consent_version

REPO_PRIVACY = Path(__file__).resolve().parents[4] / "PRIVACY.md"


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
