"""TDD tests for `setup texts` and provisioning bundle handling (T-060).

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import tomllib
from collections.abc import Callable
from pathlib import Path

import pytest
from ogk_agent.platform.fake.secrets import FakeSecretStore
from ogk_agent.setup.bundle import BundleError, apply_bundle, validate_bundle
from ogk_agent.setup.texts import bilingual_message, render_setup_texts


def test_t060_install_texts_uses_catalog(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    consent_path, messages_path = render_setup_texts(out_dir)

    assert consent_path == out_dir / "consent.txt"
    assert messages_path == out_dir / "messages.iss"
    # UTF-8 with BOM is required by Inno Setup for Vietnamese diacritics.
    consent_raw = consent_path.read_bytes()
    messages_raw = messages_path.read_bytes()
    assert consent_raw.startswith(b"\xef\xbb\xbf")
    assert messages_raw.startswith(b"\xef\xbb\xbf")

    consent_text = consent_raw.decode("utf-8-sig")
    assert "PRIVACY.md" in consent_text
    assert "HideFastUserSwitching" in consent_text
    assert "Tôi là cha mẹ hoặc người giám hộ hợp pháp" in consent_text
    assert "I am the parent or legal guardian" in consent_text

    messages_text = messages_raw.decode("utf-8-sig")
    assert "[CustomMessages]" in messages_text
    assert "OgkServiceDisplayName=" in messages_text
    assert "OgkConsentAccept=" in messages_text
    assert "OgkDoneText=" in messages_text


def test_t060_bilingual_message_returns_vi_and_en() -> None:
    lines = bilingual_message("installer.conflict", reason="service_conflict")
    assert len(lines) == 2
    assert "service_conflict" in lines[0]
    assert "service_conflict" in lines[1]
    assert lines[0] != lines[1]


def test_t060_provision_seals_with_target_store(tmp_path: Path, make_bundle: Callable[..., Path]) -> None:
    bundle = make_bundle(refresh_token="secret-rt-123")
    data_dir = tmp_path / "ProgramData" / "OGK"
    data_dir.mkdir(parents=True)
    secrets = FakeSecretStore()

    validated = validate_bundle(bundle, data_dir=data_dir)
    apply_bundle(validated, data_dir=data_dir, secret_store=secrets)

    assert (data_dir / "config.toml").is_file()
    assert (data_dir / "keys.json").is_file()
    assert (data_dir / "ogk-ca.pem").is_file()
    assert secrets.load("refresh_token") == b"secret-rt-123"
    # Plaintext token must never exist in data_dir.
    assert not (data_dir / "refresh_token").exists()
    assert not (data_dir / "secrets" / "refresh_token").exists()
    # Copied config.toml must point ca_file at the installed copy inside data_dir.
    installed = tomllib.loads((data_dir / "config.toml").read_text(encoding="utf-8"))
    assert installed["ca_file"] == str(data_dir / "ogk-ca.pem")


def test_t060_bundle_rejects_missing_files(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(BundleError) as exc:
        validate_bundle(empty_dir, data_dir=tmp_path)
    assert exc.value.code == "bundle_missing_config"


def test_t060_setup_texts_emits_all_wizard_ui_messages(tmp_path: Path) -> None:
    """Item 22: `setup texts` emits every wizard `Ui*` string from the VI/EN catalogs."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    messages_text = messages_path.read_text(encoding="utf-8-sig")
    expected_ui = (
        "UiChildTitle",
        "UiChildDescription",
        "UiChildLabel",
        "UiChildRequired",
        "UiChildInvalid",
        "UiBundleTitle",
        "UiBundleDescription",
        "UiBundleLabel",
        "UiBundleMissing",
        "UiConsentDecline",
        "UiWrongDir",
        "UiStageMissing",
        "UiStepNotRun",
        "UiStepNoResult",
        "UiStepFailedGeneric",
        "UiApplyFailedFresh",
        "UiApplyFailedUpgrade",
        "UiRollbackFailed",
        "UiFinishFailed",
        "UiRemoveAborted",
    )
    for name in expected_ui:
        assert f"\n{name}=" in messages_text, f"missing {name} in messages.iss"


def test_t060_setup_texts_emits_the_silent_install_refusal_from_the_catalogs(tmp_path: Path) -> None:
    """Review round 2, item 13: the wizard's silent-install refusal comes from the catalogs, not from ogk.iss."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    lines = messages_path.read_text(encoding="utf-8-sig").splitlines()
    line = next(entry for entry in lines if entry.startswith("UiSilentRefused="))
    assert "chế độ im lặng" in line  # Vietnamese first
    assert "silent install" in line  # then English


def test_t060_consent_and_finish_texts_state_nt1_tray_suspension(tmp_path: Path) -> None:
    """Item 23: consent and finish texts must not promise an always-visible tray; state NT1 suspension."""
    consent_path, messages_path = render_setup_texts(tmp_path / "out")
    consent_text = consent_path.read_text(encoding="utf-8-sig")
    messages_text = messages_path.read_text(encoding="utf-8-sig")

    assert "always visible" not in consent_text.lower()
    assert "luôn hiển thị" not in consent_text.lower()
    assert "suspended" in consent_text.lower()
    assert "tạm ngưng" in consent_text.lower()
    assert "NT1" in consent_text

    done_line = next(line for line in messages_text.splitlines() if line.startswith("OgkDoneText="))
    assert "suspended" in done_line.lower()
    assert "tạm ngưng" in done_line.lower()
    assert "NT1" in done_line


def test_t060_a_validated_bundle_never_prints_the_refresh_token(
    tmp_path: Path, make_bundle: Callable[..., Path]
) -> None:
    """A debug print, a pytest failure or a traceback shows `repr(...)`: the token must not be in it."""
    validated = validate_bundle(make_bundle(refresh_token="secret-token-123"), data_dir=tmp_path / "ProgramData")

    assert "secret-token-123" not in repr(validated)
    assert "secret-token-123" not in str(validated)


def test_t109_setup_texts_emits_pairing_wizard_ui_messages(tmp_path: Path) -> None:
    """T-109: `setup texts` emits the pairing wizard `Ui*` strings from both catalogs."""
    _consent_path, messages_path = render_setup_texts(tmp_path / "out")
    messages_text = messages_path.read_text(encoding="utf-8-sig")
    expected_ui = (
        "UiModeTitle",
        "UiModeDescription",
        "UiModeUpdate",
        "UiPairAgain",
        "UiAddChild",
        "UiCodeTitle",
        "UiCodeDescription",
        "UiCodeLabel",
        "UiCodeMalformed",
        "UiPairRetry",
        "UiPairGiveUp",
    )
    for name in expected_ui:
        assert f"\n{name}=" in messages_text, f"missing {name} in messages.iss"
