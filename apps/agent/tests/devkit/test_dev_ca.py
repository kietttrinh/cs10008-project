"""Tests for the development CA and server certificate generator.

Owner: SV-Client · Tasks: T-014, T-045
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from devkit.make_dev_ca import compute_spki_pin, generate_dev_ca, main


def test_f4_6_dev_ca_creates_files_and_matching_spki_pin(tmp_path: Path) -> None:
    bundle = generate_dev_ca(tmp_path)

    assert bundle.ca_pem.is_file()
    assert bundle.server_pem.is_file()
    assert bundle.server_key.is_file()
    assert bundle.pin_txt.is_file()

    server_cert = x509.load_pem_x509_certificate(bundle.server_pem.read_bytes())
    ca_cert = x509.load_pem_x509_certificate(bundle.ca_pem.read_bytes())

    # The certificate must be signed by the generated CA and match the saved SPKI pin.
    server_cert.verify_directly_issued_by(ca_cert)
    spki_der = server_cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    expected_pin = base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")

    assert bundle.pin == expected_pin
    assert compute_spki_pin(server_cert) == expected_pin
    assert bundle.pin_txt.read_text(encoding="utf-8").strip() == expected_pin


def test_f4_6_dev_ca_includes_default_and_extra_san_hosts(tmp_path: Path) -> None:
    bundle = generate_dev_ca(tmp_path, extra_hosts=["ogk.local.test", "192.0.2.10"])
    server_cert = x509.load_pem_x509_certificate(bundle.server_pem.read_bytes())
    san = server_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value

    dns_names = set(san.get_values_for_type(x509.DNSName))
    ip_addrs = set(san.get_values_for_type(x509.IPAddress))

    assert {"localhost", "ogk.local.test"} <= dns_names
    assert {
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("::1"),
        ipaddress.ip_address("192.0.2.10"),
    } <= ip_addrs


def test_f4_6_dev_ca_refuses_overwrite_without_force(tmp_path: Path) -> None:
    first = generate_dev_ca(tmp_path)
    original_pin = first.pin_txt.read_text(encoding="utf-8")

    with pytest.raises(FileExistsError):
        generate_dev_ca(tmp_path)

    assert first.pin_txt.read_text(encoding="utf-8") == original_pin

    # With force=True, existing files are replaced cleanly.
    second = generate_dev_ca(tmp_path, force=True)
    assert second.pin_txt.read_text(encoding="utf-8").strip() == second.pin


def test_f4_6_dev_ca_cli_supports_out_host_and_force(tmp_path: Path) -> None:
    code = main(["--out", str(tmp_path), "--host", "lab.example.test"])
    assert code == 0
    assert (tmp_path / "pin.txt").is_file()

    # Running again without --force must fail with a non-zero exit code.
    assert main(["--out", str(tmp_path)]) != 0
    assert main(["--out", str(tmp_path), "--force"]) == 0
