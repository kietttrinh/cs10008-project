"""Owner: SV-Server — F4.3."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import SignatureRejected, sign, verify


def test_f4_3_tampered_policy_rejected():
    sk = Ed25519PrivateKey.generate()
    env = sign(sk, {"version": 42, "quota_min": {"weekday": 90}}, kid="srv-1")
    assert verify({"srv-1": sk.public_key()}, env)["version"] == 42
    env2 = env.model_copy(update={"body": {"version": 42, "quota_min": {"weekday": 900}}})
    with pytest.raises(SignatureRejected):
        verify({"srv-1": sk.public_key()}, env2)
    with pytest.raises(SignatureRejected):
        verify({"other": sk.public_key()}, env)
