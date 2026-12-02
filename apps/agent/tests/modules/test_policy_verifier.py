"""PolicyVerifier: every way a policy can be refused, and the order of the checks.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import base64
import typing
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given
from hypothesis import strategies as st
from ogk_agent.modules.policy_verifier import PolicyVerifier, Rejected, Verified
from ogk_agent.service.bus_messages import PolicyRejected
from ogk_core.crypto.signing import sign
from ogk_core.protocol.messages import SignedEnvelope

CHILD = "child-0001"
SK = Ed25519PrivateKey.generate()
KID = "srv-test"


def _verifier(child_id: str = CHILD) -> PolicyVerifier:
    return PolicyVerifier({KID: SK.public_key()}, child_id)


def _body(version: int = 42, child_id: str = CHILD) -> dict[str, Any]:
    return {"policy_id": "pol-abcdef", "child_id": child_id, "version": version, "set_by": {"display": "Parent"}}


def _signed(body: dict[str, Any] | None = None, kid: str = KID) -> SignedEnvelope:
    return sign(SK, _body() if body is None else body, kid)


def test_f4_3_valid_envelope_returns_body() -> None:
    env = _signed()
    result = _verifier().check(env, current_version=41)
    assert result == Verified(body=env.body)


def test_f4_3_first_policy_ever_is_accepted_with_current_version_zero() -> None:
    assert isinstance(_verifier().check(_signed(_body(version=1)), current_version=0), Verified)


def test_f4_3_tampered_policy_rejected() -> None:
    env = _signed()
    # One character of a body string changed after signing.
    tampered_body = {**env.body, "policy_id": "pol-abcdeX"}
    assert _verifier().check(env.model_copy(update={"body": tampered_body}), 41) == Rejected("bad_signature", None)
    # One byte of the signature changed.
    raw = bytearray(base64.b64decode(env.sig))
    raw[0] ^= 0x01
    forged = env.model_copy(update={"sig": base64.b64encode(bytes(raw)).decode()})
    assert _verifier().check(forged, 41) == Rejected("bad_signature", None)


def test_f4_3_unknown_kid() -> None:
    assert _verifier().check(_signed(kid="attacker-key"), current_version=41) == Rejected("unknown_kid", None)


def test_f4_3_rollback_equal_and_lower_version() -> None:
    v = _verifier()
    assert v.check(_signed(_body(version=41)), current_version=41) == Rejected("rollback", 41)
    assert v.check(_signed(_body(version=3)), current_version=41) == Rejected("rollback", 3)
    assert isinstance(v.check(_signed(_body(version=42)), current_version=41), Verified)


def test_f4_3_wrong_child() -> None:
    result = _verifier().check(_signed(_body(child_id="someone-else")), current_version=41)
    assert result == Rejected("wrong_child", 42)


def test_f4_3_malformed_body_missing_version() -> None:
    body = _body()
    del body["version"]
    assert _verifier().check(_signed(body), current_version=0) == Rejected("malformed", None)


def test_f4_3_malformed_body_bad_types() -> None:
    v = _verifier()
    for bad in ({**_body(), "version": "42"}, {**_body(), "version": 0}, {**_body(), "version": True}):
        assert v.check(_signed(bad), current_version=0).__class__ is Rejected
    assert v.check(_signed({**_body(), "child_id": 7}), current_version=0) == Rejected("malformed", 42)
    missing_child = {k: val for k, val in _body().items() if k != "child_id"}
    assert v.check(_signed(missing_child), current_version=0) == Rejected("malformed", 42)


def test_f4_3_signature_checked_before_version() -> None:
    # A rollback AND a bad signature: the caller must only learn "bad_signature".
    env = _signed(_body(version=1))
    tampered = env.model_copy(update={"body": {**env.body, "policy_id": "other"}})
    assert _verifier().check(tampered, current_version=41) == Rejected("bad_signature", None)


def test_f4_3_signature_checked_before_child() -> None:
    env = _signed(_body(child_id="someone-else"))
    forged = env.model_copy(update={"sig": base64.b64encode(b"x" * 64).decode()})
    assert _verifier().check(forged, current_version=0).__class__ is Rejected
    assert _verifier().check(forged, current_version=0) == Rejected("bad_signature", None)


def test_f4_3_every_code_is_known_to_the_bus_event() -> None:
    allowed = set(typing.get_args(typing.get_type_hints(PolicyRejected)["code"]))
    results = [
        _verifier().check(_signed(kid="nope"), 0),
        _verifier().check(_signed(_body(version=1)), 5),
        _verifier().check(_signed(_body(child_id="x")), 0),
        _verifier().check(_signed({"child_id": CHILD}), 0),
    ]
    assert {r.code for r in results if isinstance(r, Rejected)} <= allowed
    assert {r.code for r in results if isinstance(r, Rejected)} == {
        "unknown_kid",
        "rollback",
        "wrong_child",
        "malformed",
    }


_json_leaf = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text() | st.binary()
_garbage = st.recursive(
    _json_leaf, lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(), c, max_size=4), max_leaves=12
)


@given(
    body=st.dictionaries(st.text(), _garbage, max_size=6),
    sig=st.text() | st.binary(),
    kid=st.sampled_from([KID, "other"]) | st.text(),
    current=st.integers(min_value=-5, max_value=10**6),
)
def test_f4_3_never_raises_on_garbage(body: dict[str, Any], sig: Any, kid: Any, current: int) -> None:
    # model_construct skips pydantic validation so that even impossible values (bytes) reach check().
    env = SignedEnvelope.model_construct(body=body, alg="Ed25519", kid=kid, sig=sig)
    result = _verifier().check(env, current)
    assert isinstance(result, Rejected)  # random data can never pass a real signature
    assert result.code in {"bad_signature", "unknown_kid", "malformed", "rollback", "wrong_child"}


@given(
    version=st.one_of(st.none(), st.text(), st.integers(), st.lists(st.integers())),
    child=st.one_of(st.none(), st.integers(), st.text()),
)
def test_f4_3_never_raises_on_validly_signed_garbage_body(version: Any, child: Any) -> None:
    # A real signature over a nonsense body must still come back as a Rejected or a Verified, never an exception.
    result = _verifier().check(_signed({"version": version, "child_id": child}), current_version=0)
    assert isinstance(result, Rejected | Verified)
