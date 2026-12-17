"""Ed25519 sign/verify over JCS(body) for policies/commands (F4.3, ADR-0002). Owner: SV-Server · Review: SV-Client."""

from __future__ import annotations

import base64
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ogk_core.protocol.canonical import jcs
from ogk_core.protocol.messages import SignedEnvelope

RejectCode = Literal["unknown_kid", "bad_signature"]


class SignatureRejected(Exception):
    """A signed envelope the caller must not trust. Branch on ``code``; the message equals the code.

    Owner: SV-Server · Task: T-012
    """

    def __init__(self, code: RejectCode) -> None:
        super().__init__(code)  # str(exc) stays the code: existing callers compare it
        self.code: RejectCode = code


def sign(sk: Ed25519PrivateKey, body: dict[str, Any], kid: str) -> SignedEnvelope:
    return SignedEnvelope(body=body, kid=kid, sig=base64.b64encode(sk.sign(jcs(body))).decode())


def verify(pinned: dict[str, Ed25519PublicKey], env: SignedEnvelope) -> dict[str, Any]:
    pk = pinned.get(env.kid)
    if pk is None:
        raise SignatureRejected("unknown_kid")
    try:
        pk.verify(base64.b64decode(env.sig), jcs(env.body))
    except Exception as e:  # InvalidSignature, base64 error
        raise SignatureRejected("bad_signature") from e
    return env.body
