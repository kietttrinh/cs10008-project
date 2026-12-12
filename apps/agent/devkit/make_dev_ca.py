"""Generate a local development CA, TLS server certificate, and SPKI pin.

The certificate covers `localhost`, `127.0.0.1`, `::1`, plus any extra `--host` values.
Existing files are never overwritten unless `--force` is passed so accidental reruns do
not silently break already-provisioned test agents.

Owner: SV-Client · Tasks: T-014, T-045
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_SAN_HOSTS: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")
_CERT_VALIDITY_DAYS = 365


@dataclass(frozen=True, slots=True)
class DevCaBundle:
    """Paths and SPKI pin created by `generate_dev_ca`.

    Owner: SV-Client · Tasks: T-014, T-045
    """

    ca_pem: Path
    server_pem: Path
    server_key: Path
    pin_txt: Path
    pin: str


def compute_spki_pin(cert: x509.Certificate) -> str:
    """Return base64(SHA-256(SubjectPublicKeyInfo DER)) for TLS pin verification."""
    # Pinning the public key (SPKI) matches the wire contract and survives re-signing the same key.
    spki_der = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")


def _build_san_entries(hosts: Sequence[str]) -> list[x509.GeneralName]:
    """Turn host strings into deduplicated X.509 IPAddress or DNSName entries."""
    entries: list[x509.GeneralName] = []
    seen: set[str] = set()
    for raw in (*DEFAULT_SAN_HOSTS, *hosts):
        host = raw.strip()
        if not host or host in seen:
            continue
        seen.add(host)
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            entries.append(x509.DNSName(host))
    return entries


def _build_ca_cert(ca_key: ec.EllipticCurvePrivateKey, now: datetime) -> x509.Certificate:
    """Create a self-signed root CA valid for local development TLS."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK Development CA")])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=_CERT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def _build_server_cert(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    server_key: ec.EllipticCurvePrivateKey,
    san_entries: Sequence[x509.GeneralName],
    now: datetime,
) -> x509.Certificate:
    """Create a TLS server certificate signed by the development CA."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=_CERT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(list(san_entries)), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def generate_dev_ca(out_dir: Path, *, extra_hosts: Sequence[str] = (), force: bool = False) -> DevCaBundle:
    """Create `ca.pem`, `server.pem`, `server.key`, and `pin.txt` inside `out_dir`.

    Raises `FileExistsError` if any output file already exists and `force` is False.
    """
    targets = (out_dir / "ca.pem", out_dir / "server.pem", out_dir / "server.key", out_dir / "pin.txt")
    if not force:
        existing = [path for path in targets if path.exists()]
        if existing:
            raise FileExistsError(f"Refusing to overwrite existing files without --force: {existing[0].name}")

    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _build_ca_cert(ca_key, now)
    server_cert = _build_server_cert(ca_key, ca_cert, server_key, _build_san_entries(extra_hosts), now)
    pin = compute_spki_pin(server_cert)

    ca_pem, server_pem, server_key_path, pin_txt = targets
    ca_pem.write_bytes(ca_cert.public_bytes(Encoding.PEM))
    server_pem.write_bytes(server_cert.public_bytes(Encoding.PEM))
    server_key_path.write_bytes(server_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name != "nt":
        server_key_path.chmod(0o600)
    pin_txt.write_text(f"{pin}\n", encoding="utf-8")
    return DevCaBundle(ca_pem=ca_pem, server_pem=server_pem, server_key=server_key_path, pin_txt=pin_txt, pin=pin)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for `make_dev_ca`."""
    parser = argparse.ArgumentParser(description="Create a local development CA and TLS server certificate.")
    parser.add_argument("--out", required=True, type=Path, help="Output directory for ca.pem, server.pem, server.key.")
    parser.add_argument("--host", action="append", default=[], help="Extra SAN host or IP (repeatable).")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files in --out.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for generating a development CA bundle."""
    args = build_parser().parse_args(argv)
    try:
        bundle = generate_dev_ca(args.out, extra_hosts=args.host, force=args.force)
    except FileExistsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Wrote development CA bundle to {args.out} (SPKI pin: {bundle.pin})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
