"""Owner: SV-Client — F4.6 (AgentConfig TOML loader, T-021).

Tests follow strict TDD: every error code (`config_unreadable`, `config_malformed`,
`config_unknown_key`, `config_bad_value`), the 64 KB size limit, UUID and URL rules,
and stand-alone mode when `server_url` is absent or empty. Error messages must carry
only a fixed code to protect the input (NT2).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from ogk_agent.service.config import AgentConfig, ConfigError, load_config

PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
GOOD_DEVICE = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a"
GOOD_CHILD = "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6b"


def test_standalone_when_no_server_url(tmp_path: Path) -> None:
    # Missing file -> defaults (all optional fields None, standalone=True).
    cfg = load_config(tmp_path / "missing.toml")
    assert cfg == AgentConfig()
    assert cfg.device_id is None
    assert cfg.child_id is None
    assert cfg.server_url is None
    assert cfg.strategy == "degraded_safe"
    assert cfg.language == "vi"
    assert cfg.allow_insecure_dev is False
    assert cfg.allow_proxy is False
    assert cfg.standalone is True

    # Empty server_url in file -> normalized to None, standalone=True.
    path = tmp_path / "empty_url.toml"
    path.write_text('server_url = ""\n', encoding="utf-8")
    loaded = load_config(path)
    assert loaded.server_url is None
    assert loaded.standalone is True


def test_load_good_config_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        f'device_id = "{GOOD_DEVICE.upper()}"\n'
        f'child_id = "{GOOD_CHILD}"\n'
        'server_url = "https://ogk.example.test:8443"\n'
        f"ca_file = {json.dumps(str(tmp_path / 'ca.pem'))}\n"
        f'spki_pins = ["{PIN}"]\n'
        'strategy = "fail_closed"\n'
        'language = "en"\n'
        "allow_proxy = true\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.device_id == GOOD_DEVICE
    assert cfg.child_id == GOOD_CHILD
    assert cfg.server_url == "https://ogk.example.test:8443"
    assert cfg.strategy == "fail_closed"
    assert cfg.language == "en"
    assert cfg.ca_file == str(tmp_path / "ca.pem")
    assert cfg.spki_pins == [PIN]
    assert cfg.allow_proxy is True
    assert cfg.standalone is False


def test_local_http_allowed_only_when_allow_insecure_dev_is_true(tmp_path: Path) -> None:
    for url in ("http://127.0.0.1:8000", "http://localhost:8000", "http://127.0.0.1", "http://localhost/api"):
        path = tmp_path / "dev.toml"
        path.write_text(f'server_url = "{url}"\nallow_insecure_dev = true\n', encoding="utf-8")
        cfg = load_config(path)
        assert cfg.server_url == url
        assert cfg.standalone is False

        # Without allow_insecure_dev = true, the same http:// URL is rejected.
        path.write_text(f'server_url = "{url}"\n', encoding="utf-8")
        with pytest.raises(ConfigError) as exc_info:
            load_config(path)
        assert exc_info.value.code == "config_bad_value"
        assert url not in str(exc_info.value)


def test_config_unreadable_when_file_exceeds_64_kb_or_is_directory(tmp_path: Path) -> None:
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" + b"a" * 65536)
    with pytest.raises(ConfigError) as exc_info:
        load_config(big)
    assert exc_info.value.code == "config_unreadable"

    # A directory where a file is expected also fails with config_unreadable.
    folder = tmp_path / "dir.toml"
    folder.mkdir()
    with pytest.raises(ConfigError) as exc_info:
        load_config(folder)
    assert exc_info.value.code == "config_unreadable"

    # Bytes that are not valid UTF-8 cannot be a TOML text file.
    bad_utf8 = tmp_path / "bad_utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_utf8)
    assert exc_info.value.code == "config_unreadable"


def test_config_malformed_on_invalid_toml_syntax(tmp_path: Path) -> None:
    path = tmp_path / "broken.toml"
    path.write_text("server_url = [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError) as exc_info:
        load_config(path)
    assert exc_info.value.code == "config_malformed"
    assert "unclosed" not in str(exc_info.value)


def test_config_unknown_key_rejected_and_data_dir_is_not_configurable(tmp_path: Path) -> None:
    for key in ("data_dir", "secret_key", "extra"):
        path = tmp_path / "unknown.toml"
        path.write_text(f'{key} = "secret-value.example"\n', encoding="utf-8")
        with pytest.raises(ConfigError) as exc_info:
            load_config(path)
        assert exc_info.value.code == "config_unknown_key"
        assert str(exc_info.value) == "config_unknown_key"
        assert "secret-value" not in str(exc_info.value)


def test_f1_1_lock_mode_defaults_to_the_windows_lock_and_accepts_the_overlay(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    assert load_config(path).lock_mode == "windows"
    for mode in ("windows", "overlay"):
        path.write_text(f'lock_mode = "{mode}"\n', encoding="utf-8")
        assert load_config(path).lock_mode == mode


@pytest.mark.parametrize(
    ("toml_text", "expected_key"),
    [
        ('lock_mode = "credential"', "lock_mode"),
        ("lock_mode = 1", "lock_mode"),
        ('lock_mode = ""', "lock_mode"),
        ('device_id = "not-a-uuid-secret"', "device_id"),
        ("device_id = 12345", "device_id"),
        ('child_id = "12345-secret"', "child_id"),
        ("child_id = true", "child_id"),
        ('server_url = "http://remote.example.test"', "server_url"),
        ('server_url = "http://127.0.0.1.evil.test"\nallow_insecure_dev = true', "server_url"),
        ('server_url = "http://localhost.evil.test"\nallow_insecure_dev = true', "server_url"),
        ('server_url = "https://"', "server_url"),
        ('server_url = "ftp://ogk.example.test"', "server_url"),
        ("server_url = 99", "server_url"),
        ('allow_insecure_dev = "yes"', "allow_insecure_dev"),
        ('allow_proxy = "true"', "allow_proxy"),
        ("allow_proxy = 1", "allow_proxy"),
        ('strategy = "BadStrategy"', "strategy"),
        ('strategy = "has-hyphen"', "strategy"),
        ('strategy = ""', "strategy"),
        (f'strategy = "{"a" * 33}"', "strategy"),
        ("strategy = 1", "strategy"),
        ('language = "fr"', "language"),
        ("language = 1", "language"),
    ],
)
def test_config_bad_value_for_invalid_types_or_formats(tmp_path: Path, toml_text: str, expected_key: str) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(toml_text + "\n", encoding="utf-8")
    with pytest.raises(ConfigError) as exc_info:
        load_config(path)
    err = exc_info.value
    assert err.code == "config_bad_value"
    assert str(err) == "config_bad_value"
    assert expected_key not in str(err)


@pytest.mark.parametrize(
    ("entry", "code"),
    [
        ('"private.example" = 1', "config_unknown_key"),
        ('server_url = "https://[private.example]"', "config_bad_value"),
        ('server_url = "https://private.example:xyz"', "config_bad_value"),
        ('server_url = "https://private.example:0"', "config_bad_value"),
        ('server_url = "https://private.example:65536"', "config_bad_value"),
        ('server_url = "https://private.example:"', "config_bad_value"),
        ('server_url = "https://name:password@private.example"', "config_bad_value"),
        ('server_url = "https://@private.example"', "config_bad_value"),
    ],
)
def test_config_diagnostics_are_fixed_codes(tmp_path: Path, entry: str, code: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(entry, encoding="utf-8")
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert str(error.value) == code


@pytest.mark.parametrize(
    "ca,pins",
    [
        (None, None),
        ("absolute", None),
        (None, [PIN]),
        ("relative.pem", [PIN]),
        ("absolute", []),
        ("absolute", PIN),
        ("absolute", ["????"]),
        ("absolute", ["YQ=="]),
        ("absolute", [1]),
    ],
)
def test_f5_connected_config_requires_absolute_ca_and_sha256_pins(tmp_path: Path, ca: str | None, pins: object) -> None:
    ca_file = str(tmp_path / "ca.pem") if ca == "absolute" else ca
    values = {"server_url": "https://ogk.example.test", "ca_file": ca_file, "spki_pins": pins}
    config = tmp_path / "config.toml"
    config.write_text("\n".join(f"{key} = {json.dumps(value)}" for key, value in values.items() if value is not None))
    with pytest.raises(ConfigError, match=r"^config_bad_value$"):
        load_config(config)
