"""Ed25519PolicySigner and NoPolicyNudge: the server's policy-signing adapter and the no-op nudge.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import base64
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import SignatureRejected, verify
from ogk_core.protocol.messages import SignedEnvelope
from ogk_server.infra.nudger import NoPolicyNudge
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.settings import SigningKey

BODY = {"version": 42, "quota_min": {"weekday": 90, "weekend": 150}, "tz": "Asia/Ho_Chi_Minh"}


def _envelope(body: dict[str, object], signature: bytes, kid: str) -> SignedEnvelope:
    return SignedEnvelope(body=body, kid=kid, sig=base64.b64encode(signature).decode())


def test_f4_3_signature_is_64_bytes_and_verifies_with_the_policy_public_key() -> None:
    private = Ed25519PrivateKey.generate()
    signer = Ed25519PolicySigner(SigningKey("srv-2026-12", private))
    signature = signer.sign(BODY)
    assert signer.kid == "srv-2026-12"
    assert len(signature) == 64
    assert verify({"srv-2026-12": private.public_key()}, _envelope(BODY, signature, "srv-2026-12")) == BODY


def test_f4_3_signature_does_not_verify_with_another_key_or_another_body() -> None:
    private = Ed25519PrivateKey.generate()
    signature = Ed25519PolicySigner(SigningKey("srv-2026-12", private)).sign(BODY)
    other = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(SignatureRejected):
        verify({"srv-2026-12": other}, _envelope(BODY, signature, "srv-2026-12"))
    with pytest.raises(SignatureRejected):
        verify({"srv-2026-12": private.public_key()}, _envelope({**BODY, "version": 43}, signature, "srv-2026-12"))


async def test_f4_2_no_nudge_does_nothing_and_does_not_raise() -> None:
    assert await NoPolicyNudge().policy_published(uuid.uuid4(), 42) is None
