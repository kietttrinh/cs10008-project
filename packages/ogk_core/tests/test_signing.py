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


# --- SignatureRejected.code (T-012 step 4) -------------------------------------------------

SK = Ed25519PrivateKey.generate()
ENV = sign(SK, {"version": 1}, kid="srv-1")


@pytest.mark.parametrize(
    ("pinned", "envelope", "code"),
    [
        ({"other": SK.public_key()}, ENV, "unknown_kid"),
        ({"srv-1": SK.public_key()}, ENV.model_copy(update={"body": {"version": 2}}), "bad_signature"),
        ({"srv-1": SK.public_key()}, ENV.model_copy(update={"sig": "not base64!"}), "bad_signature"),
        ({"srv-1": Ed25519PrivateKey.generate().public_key()}, ENV, "bad_signature"),
    ],
)
def test_f4_3_signature_rejected_carries_a_code(pinned, envelope, code):
    """Callers branch on `.code` (like PolicyParseError) instead of matching the message."""
    with pytest.raises(SignatureRejected) as caught:
        verify(pinned, envelope)
    assert caught.value.code == code
    assert str(caught.value) == code  # unchanged: the agent's policy_verifier still compares str(exc)
