"""PolicyVerifier: decides whether a signed envelope may become the active policy (F4.3).

It is a plain function-like object, not a Module: it has no state except the pinned keys and
the configured child, and it never touches the bus. The engine that owns it turns a
`Rejected` into a `PolicyRejected` event.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ogk_core.crypto.signing import SignatureRejected, verify
from ogk_core.protocol.messages import SignedEnvelope

RejectCode = Literal["bad_signature", "unknown_kid", "rollback", "wrong_child", "malformed"]  # as PolicyRejected.code


@dataclass(frozen=True, slots=True)
class Verified:
    """The signature is good and the body passed every check. `body` is what the signer signed.

    Owner: SV-Client · Task: T-010
    """

    body: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Rejected:
    """Refused. `code` is one of the codes of `bus_messages.PolicyRejected`.

    `version` is filled only when the signature was good (so the number is trustworthy). For
    `bad_signature` and `unknown_kid` it is None: the body is unproven, so nothing inside it
    is reported or logged as fact.

    Owner: SV-Client · Task: T-010
    """

    code: RejectCode
    version: int | None


class PolicyVerifier:
    """Signature first, then the body checks.

    Order matters: the signature is checked FIRST so nothing inside an unsigned or edited body
    (its version, its child) can influence the answer. An attacker who edits a file therefore
    only ever learns "bad_signature", never which other rule they would also have broken.

    Owner: SV-Client · Task: T-010
    """

    def __init__(self, pinned: dict[str, Ed25519PublicKey], child_id: str) -> None:
        self._pinned = pinned
        self._child_id = child_id

    @property
    def child_id(self) -> str:
        """Expose the verified child so the engine can check that both use the same ID."""
        return self._child_id

    def check(self, envelope: SignedEnvelope, current_version: int) -> Verified | Rejected:
        """Never raises: any unexpected failure on hostile input becomes Rejected("malformed").

        Owner: SV-Client · Task: T-010
        """
        try:
            return self._check(envelope, current_version)
        except Exception:  # hostile input must never crash the caller
            return Rejected("malformed", None)

    def _check(self, envelope: SignedEnvelope, current_version: int) -> Verified | Rejected:
        try:
            body = verify(self._pinned, envelope)  # (1) signature
        except SignatureRejected as exc:
            return Rejected("unknown_kid" if str(exc) == "unknown_kid" else "bad_signature", None)
        version = _readable_version(body)
        child = body.get("child_id")
        if version is None or version < 1 or not isinstance(child, str):  # (2) shape
            return Rejected("malformed", version)
        if version <= current_version:  # (3) anti-rollback
            return Rejected("rollback", version)
        if not hmac.compare_digest(child.encode("utf-8"), self._child_id.encode("utf-8")):  # (4) right child
            return Rejected("wrong_child", version)
        return Verified(body)


def _readable_version(body: Any) -> int | None:
    """The integer `version` of a body, or None. `bool` is an int in Python, so it is excluded on purpose."""
    version = body.get("version") if isinstance(body, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else None
