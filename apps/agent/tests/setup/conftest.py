"""Shared fixtures for T-060 setup tests.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_agent.store.pinned_keys import dump_public_key


@pytest.fixture(autouse=True)
def _restore_structlog_config() -> Iterator[None]:
    """Undo the global structlog setup that `setup` CLI tests trigger.

    Why: `run_setup_cli` configures structlog for the whole process (an INFO filter that writes
    to stderr). Without this reset the setting leaks into later tests in the same run, and
    tests that capture DEBUG events (for example the server's log tests) see nothing.
    """
    saved = structlog.get_config()
    yield
    structlog.configure(**saved)


@pytest.fixture
def make_bundle(tmp_path: Path) -> Callable[..., Path]:
    """Create a valid provisioning bundle directory for tests.

    Owner: SV-Client · Task: T-060
    """

    def _create(
        *,
        name: str = "bundle",
        include_ca: bool = True,
        refresh_in_secrets: bool = True,
        refresh_token: str = "test-refresh-token-value",
    ) -> Path:
        bundle = tmp_path / name
        bundle.mkdir(parents=True, exist_ok=True)
        pin = base64.b64encode(b"\x11" * 32).decode("ascii")
        ca_path = bundle / "ca.pem"
        if include_ca:
            ca_path.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
        config_lines = [
            'server_url = "https://127.0.0.1:8443"',
            f'device_id = "{uuid.uuid4()}"',
            f'child_id = "{uuid.uuid4()}"',
            f"ca_file = {json.dumps(str(ca_path.resolve()))}",
            f'spki_pins = ["{pin}"]',
        ]
        (bundle / "config.toml").write_text("\n".join(config_lines) + "\n", encoding="utf-8")
        pub = Ed25519PrivateKey.generate().public_key()
        keys_payload = {"keys": [{"kid": "srv-2026-12", "public_key": dump_public_key(pub)}]}
        (bundle / "keys.json").write_text(json.dumps(keys_payload, indent=2) + "\n", encoding="utf-8")
        if refresh_in_secrets:
            secrets_dir = bundle / "secrets"
            secrets_dir.mkdir(exist_ok=True)
            (secrets_dir / "refresh_token").write_text(refresh_token, encoding="utf-8")
        else:
            (bundle / "refresh_token").write_text(refresh_token, encoding="utf-8")
        return bundle

    return _create
