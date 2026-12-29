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
from ogk_agent.service.config import AgentConfig, ConfigError, load_config, load_config_lenient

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
        path.write_text(f'server_url = "{url}"\n' + _TLS, encoding="utf-8")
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


def test_f1_1_lock_mode_defaults_to_the_overlay_and_accepts_the_windows_lock(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    assert load_config(path).lock_mode == "overlay"
    path.write_text('language = "en"\n', encoding="utf-8")
    assert load_config(path).lock_mode == "overlay"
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


# --- T-064: DNS over TLS settings (dot_mode, dot_server, dot_pin_sha256) ---------------------------

PIN_A_HEX = "0123456789abcdef" * 4  # pragma: allowlist secret (fake 64-hex test pin = 32 bytes)
PIN_B_HEX = "fedcba9876543210" * 4  # pragma: allowlist secret (fake test pin)
SERVER_V4 = "192.0.2.53"  # documentation address (RFC 5737), never a real resolver


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


def _bad_value_for(tmp_path: Path, text: str) -> ConfigError:
    with pytest.raises(ConfigError) as exc_info:
        load_config(_write(tmp_path, text))
    return exc_info.value


def test_t064_config_defaults_are_off(tmp_path: Path) -> None:
    for cfg in (AgentConfig(), load_config(tmp_path / "missing.toml")):
        assert cfg.dot_mode == "off"
        assert cfg.dot_server is None
        assert cfg.dot_pins == ()
    # An explicit "off" with no other DoT key is the same as the default.
    assert load_config(_write(tmp_path, 'dot_mode = "off"\n')) == AgentConfig()


def test_t064_config_accepts_opportunistic(tmp_path: Path) -> None:
    cfg = load_config(_write(tmp_path, 'dot_mode = "opportunistic"\n'))
    assert cfg.dot_mode == "opportunistic"
    assert cfg.dot_server is None
    assert cfg.dot_pins == ()


def test_t064_config_strict_requires_server_and_pin(tmp_path: Path) -> None:
    good = f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n'
    cfg = load_config(_write(tmp_path, good))
    assert cfg.dot_mode == "strict"
    assert cfg.dot_server == SERVER_V4
    assert cfg.dot_pins == (bytes.fromhex(PIN_A_HEX),)

    # IPv6 literals are accepted too.
    v6 = 'dot_mode = "strict"\ndot_server = "2001:db8::53"\n' + f'dot_pin_sha256 = ["{PIN_A_HEX}"]\n'
    assert load_config(_write(tmp_path, v6)).dot_server == "2001:db8::53"

    for text in (
        'dot_mode = "strict"\n',
        f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\n',
        f'dot_mode = "strict"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n',
    ):
        assert _bad_value_for(tmp_path, text).code == "config_bad_value"

    # The dataclass enforces the same rule when it is built directly (not only through the file).
    with pytest.raises(ConfigError) as exc_info:
        AgentConfig(dot_mode="strict")
    assert exc_info.value.code == "config_bad_value"


def test_t064_config_pin_is_case_insensitive_and_normalised_to_32_bytes(tmp_path: Path) -> None:
    text = f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\ndot_pin_sha256 = ["{PIN_A_HEX.upper()}"]\n'
    cfg = load_config(_write(tmp_path, text))
    assert cfg.dot_pins == (bytes.fromhex(PIN_A_HEX),)
    assert all(isinstance(pin, bytes) and len(pin) == 32 for pin in cfg.dot_pins)

    mixed = PIN_A_HEX[:30].upper() + PIN_A_HEX[30:]
    text = f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\ndot_pin_sha256 = ["{mixed}"]\n'
    assert load_config(_write(tmp_path, text)).dot_pins == (bytes.fromhex(PIN_A_HEX),)


def test_t064_config_two_pins_allowed_three_rejected(tmp_path: Path) -> None:
    head = f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\n'
    two = head + f'dot_pin_sha256 = ["{PIN_A_HEX}", "{PIN_B_HEX}"]\n'
    assert load_config(_write(tmp_path, two)).dot_pins == (bytes.fromhex(PIN_A_HEX), bytes.fromhex(PIN_B_HEX))

    three = head + f'dot_pin_sha256 = ["{PIN_A_HEX}", "{PIN_B_HEX}", "{PIN_A_HEX.upper()}"]\n'
    assert _bad_value_for(tmp_path, three).code == "config_bad_value"
    assert _bad_value_for(tmp_path, head + "dot_pin_sha256 = []\n").code == "config_bad_value"


def test_t064_config_pin_or_server_without_strict_is_rejected(tmp_path: Path) -> None:
    pin = f'dot_pin_sha256 = ["{PIN_A_HEX}"]\n'
    server = f'dot_server = "{SERVER_V4}"\n'
    for mode_line in ("", 'dot_mode = "off"\n', 'dot_mode = "opportunistic"\n'):
        for extra in (pin, server, pin + server):
            assert _bad_value_for(tmp_path, mode_line + extra).code == "config_bad_value"

    # The dataclass rejects the same combinations when built directly.
    with pytest.raises(ConfigError):
        AgentConfig(dot_mode="opportunistic", dot_server=SERVER_V4)
    with pytest.raises(ConfigError):
        AgentConfig(dot_mode="off", dot_pins=(bytes.fromhex(PIN_A_HEX),))


def test_t064_config_bad_mode_and_bad_pin_use_fixed_code(tmp_path: Path) -> None:
    head = f'dot_mode = "strict"\ndot_server = "{SERVER_V4}"\n'
    marker = "Sup3rMarkerValue"
    cases = [
        f'dot_mode = "{marker}"\n',
        'dot_mode = "STRICT"\n',
        "dot_mode = 1\n",
        head + f'dot_pin_sha256 = ["{marker}"]\n',
        head + f'dot_pin_sha256 = ["{PIN_A_HEX[:-1]}"]\n',  # 63 characters
        head + f'dot_pin_sha256 = ["{PIN_A_HEX}00"]\n',  # 66 characters
        head + f'dot_pin_sha256 = ["{"g" * 64}"]\n',  # right length, not hex
        head + f'dot_pin_sha256 = ["{PIN_A_HEX}", 5]\n',  # non-string entry
        head + f'dot_pin_sha256 = "{PIN_A_HEX}"\n',  # a bare string, not an array
        head + "dot_pin_sha256 = []\n",
    ]
    for text in cases:
        err = _bad_value_for(tmp_path, text)
        assert err.code == "config_bad_value"
        assert str(err) == "config_bad_value"
        assert marker not in str(err)
        assert PIN_A_HEX not in str(err)
        assert "dot_" not in str(err)


def test_t064_config_server_must_be_ip_literal(tmp_path: Path) -> None:
    pin = f'dot_pin_sha256 = ["{PIN_A_HEX}"]\n'
    for bad in ("resolver.example.test", "", "192.0.2.256", "192.0.2.53:853", "fe80::1%eth0", " 192.0.2.53", "192.0.2"):
        text = f'dot_mode = "strict"\ndot_server = "{bad}"\n' + pin
        err = _bad_value_for(tmp_path, text)
        assert err.code == "config_bad_value"
        assert bad.strip() == "" or bad not in str(err)
    text = 'dot_mode = "strict"\ndot_server = 192\n' + pin
    assert _bad_value_for(tmp_path, text).code == "config_bad_value"


def test_t064_config_accepts_link_local_ipv6_with_numeric_zone(tmp_path: Path) -> None:
    # The adapter pass keeps the zone of a link-local resolver (for example "fe80::53%12"), so the
    # setting must be able to name exactly that endpoint. Only a numeric Windows interface index is allowed.
    path = tmp_path / "config.toml"
    path.write_text(
        f'dot_mode = "strict"\ndot_server = "FE80::53%12"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n', encoding="utf-8"
    )
    assert load_config(path).dot_server == "fe80::53%12"
    for bad in ("fe80::53%", "fe80::53%abc", "fe80::53%12345678901", "192.0.2.53%1", "2001:db8::1%1%2"):
        text = f'dot_mode = "strict"\ndot_server = "{bad}"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n'
        assert _bad_value_for(tmp_path, text).code == "config_bad_value"


# ---------------------------------------------------------------- lenient loading: a DoT typo must not drop the rest

# An https server needs a pinned CA file (absolute path) and SPKI pins (T-053); the file need not exist here.
_CA_FILE = (Path(__file__).resolve().parent / "ca.pem").as_posix()
_TLS = f'ca_file = "{_CA_FILE}"\nspki_pins = ["{"A" * 43}="]\n'
PROVISIONED = (
    f'child_id = "{GOOD_CHILD}"\ndevice_id = "{GOOD_DEVICE}"\nserver_url = "https://ogk.example.test"\n' + _TLS
)


def test_t064_lenient_load_of_a_good_file_matches_the_strict_load(tmp_path: Path) -> None:
    path = _write(tmp_path, PROVISIONED + 'dot_mode = "opportunistic"\n')
    config, dot_error = load_config_lenient(path)
    assert dot_error is None
    assert config == load_config(path)
    assert load_config_lenient(tmp_path / "missing.toml") == (AgentConfig(), None)


@pytest.mark.parametrize(
    "bad_dot",
    [
        'dot_mode = "sometimes"\n',
        'dot_mode = "strict"\n',  # strict without a server and a pin
        'dot_mode = "strict"\ndot_server = "192.0.2.53"\ndot_pin_sha256 = ["zz"]\n',
        f'dot_mode = "opportunistic"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n',
        "dot_server = 5\n",
    ],
)
def test_t064_lenient_load_keeps_the_base_settings_when_only_the_dot_settings_are_bad(
    tmp_path: Path, bad_dot: str
) -> None:
    config, dot_error = load_config_lenient(_write(tmp_path, PROVISIONED + bad_dot))
    assert dot_error == "config_bad_value"
    assert config.child_id == GOOD_CHILD
    assert config.server_url == "https://ogk.example.test"
    assert (config.dot_mode, config.dot_server, config.dot_pins) == ("off", None, ())  # DoT back to its defaults
    with pytest.raises(ConfigError):  # the strict loader is unchanged
        load_config(tmp_path / "config.toml")


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ('strategy = "Bad Value"\n', "config_bad_value"),
        ('child_id = "nope"\n', "config_bad_value"),
        ("something_else = 1\n", "config_unknown_key"),
        ('strategy = "x\n', "config_malformed"),
        ('strategy = "bad!"\ndot_mode = "sometimes"\n', "config_bad_value"),  # base AND DoT bad: still an error
    ],
)
def test_t064_lenient_load_still_raises_for_a_base_error(tmp_path: Path, text: str, code: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_config_lenient(_write(tmp_path, text))
    assert info.value.code == code


def test_t064_lenient_load_keeps_the_file_limits(tmp_path: Path) -> None:
    big = tmp_path / "config.toml"
    big.write_bytes(b"#" * (64 * 1024 + 1))
    with pytest.raises(ConfigError) as info:
        load_config_lenient(big)
    assert info.value.code == "config_unreadable"


@pytest.mark.parametrize("key", ["dot_modee", "DOT_MODE", "dot-mode", "Dot-Server"])
def test_t064_lenient_load_treats_a_mistyped_dot_key_as_a_dot_error_and_keeps_the_base(
    tmp_path: Path, key: str
) -> None:
    config, dot_error = load_config_lenient(_write(tmp_path, PROVISIONED + f'{key} = "strict"\n'))
    assert dot_error == "config_unknown_key"
    assert (config.child_id, config.server_url) == (GOOD_CHILD, "https://ogk.example.test")
    assert config.dot_mode == "off"


def test_t064_lenient_load_still_rejects_an_unknown_key_that_is_not_dot_like(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as info:
        load_config_lenient(_write(tmp_path, PROVISIONED + 'dot_modee = "strict"\nsurprise = 1\n'))
    assert info.value.code == "config_unknown_key"


STRICT_TRIO = f'dot_mode = "strict"\ndot_server = "192.0.2.53"\ndot_pin_sha256 = ["{PIN_A_HEX}"]\n'


@pytest.mark.parametrize(
    "dot_text",
    [
        STRICT_TRIO,  # a valid trio next to a mistyped key: its values must NOT be returned
        'dot_mode = "sometimes"\n',  # a bad DoT value must not replace the earlier "unknown key" code
        'dot_mode = "strict"\n',
    ],
)
def test_t064_lenient_load_with_an_unknown_dot_key_returns_dot_defaults_and_the_unknown_key_code(
    tmp_path: Path, dot_text: str
) -> None:
    config, dot_error = load_config_lenient(_write(tmp_path, PROVISIONED + 'dot_modee = "x"\n' + dot_text))
    assert dot_error == "config_unknown_key"
    assert (config.child_id, config.server_url) == (GOOD_CHILD, "https://ogk.example.test")  # the base survives
    assert (config.dot_mode, config.dot_server, config.dot_pins) == ("off", None, ())


def test_t064_is_dot_like_key_spellings() -> None:
    from ogk_agent.service.config import is_dot_like_key

    for key in ("dot_mode", "DOT_MODE", "dot-mode", "Dot-Server", "dot", "DotMode"):
        assert is_dot_like_key(key) is True
    for key in ("device_id", "d-ot", "server_url", ""):
        assert is_dot_like_key(key) is False


# ---------------------------------------------------------------- server_url host: IDNA, empty labels, trailing dot


@pytest.mark.parametrize(
    "url",
    [
        "https://ogk.example..",  # a doubled trailing dot
        "https://a..example",  # an empty label inside the name
        "https://.example",  # an empty first label
    ],
)
def test_t064_server_url_with_empty_labels_is_rejected(tmp_path: Path, url: str) -> None:
    assert _bad_value_for(tmp_path, f'server_url = "{url}"\n').code == "config_bad_value"


@pytest.mark.parametrize("url", ["https://ogk.example.", "https://bücher.example/api", "https://ogk.example:8443/x"])
def test_t064_server_url_with_one_trailing_dot_or_an_international_name_is_accepted(tmp_path: Path, url: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f'server_url = "{url}"\n' + _TLS, encoding="utf-8")
    assert load_config(path).server_url == url  # the text is kept as the parent wrote it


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
