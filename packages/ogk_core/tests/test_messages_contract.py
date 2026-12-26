"""Agent ↔ server contract: pairing messages (F4.5). Owner: SV-Server · Review: SV-Client · Task: T-011."""

import base64
import json
import os
import uuid

import pytest
from ogk_core.protocol import messages as m
from pydantic import ValidationError

PUBKEY = os.urandom(32)  # stands in for an Ed25519 public key (always 32 bytes)
VALID = {"code": "K7QM-2XPA", "fingerprint_hash": "ab" * 32, "agent_pubkey": base64.b64encode(PUBKEY).decode()}


# --- normalize_enroll_code -------------------------------------------------------------------


@pytest.mark.parametrize(
    "typed",
    [
        "K7QM-2XPA",  # as shown on the dashboard
        "K7QM2XPA",  # without the hyphen
        "k7qm-2xpa",  # lower case
        "  K7QM-2XPA \n",  # pasted with surrounding whitespace
    ],
)
def test_f4_5_normalize_enroll_code_accepts_what_a_parent_types(typed: str) -> None:
    assert m.normalize_enroll_code(typed) == "K7QM2XPA"


@pytest.mark.parametrize(("typed", "canonical"), [("O0I1-L234", "00111234"), ("o0il-l234", "00111234")])
def test_f4_5_normalize_enroll_code_maps_crockford_look_alikes(typed: str, canonical: str) -> None:
    """Crockford Base32 has no O, I, L: they are read as 0, 1, 1 (a parent cannot tell them apart)."""
    assert m.normalize_enroll_code(typed) == canonical


@pytest.mark.parametrize(
    "typed",
    [
        "",
        "K7QM2XP",  # 7 characters
        "K7QM2XPAB",  # 9 characters
        "K7Q-M2XPA",  # hyphen in the wrong place
        "K7QM--2XPA",  # two hyphens
        "K7QM_2XPA",  # other separator
        "K7QM2XPU",  # U is not in the Crockford alphabet
        "K7QM 2XPA",  # inner space
        "K7QM2XPÄ",  # non-ASCII
    ],
)
def test_f4_5_normalize_enroll_code_rejects_anything_else(typed: str) -> None:
    with pytest.raises(ValueError, match="invalid_enroll_code"):
        m.normalize_enroll_code(typed)


# --- EnrollRequest ---------------------------------------------------------------------------


def test_f4_5_enroll_request_normalizes_the_code() -> None:
    assert m.EnrollRequest(**{**VALID, "code": "k7qm-2xpa"}).code == "K7QM2XPA"


def test_f4_5_enroll_request_round_trip() -> None:
    req = m.EnrollRequest(**VALID)
    assert m.EnrollRequest.model_validate_json(req.model_dump_json()) == req


def test_f4_5_enroll_request_exposes_the_public_key_bytes() -> None:
    assert m.EnrollRequest(**VALID).agent_pubkey_bytes() == PUBKEY


def test_f4_5_enroll_request_rejects_unknown_fields() -> None:
    """The server input is extra='forbid': e.g. a hostname or MAC must never be smuggled in (NT2)."""
    with pytest.raises(ValidationError, match="extra_forbidden"):
        m.EnrollRequest(**VALID, hostname="Laptop-An")


@pytest.mark.parametrize(
    "bad",
    [
        "ab" * 31 + "a",  # 63 characters
        "AB" * 32,  # upper case: the agent sends hashlib hexdigest() (lower case)
        "zz" * 32,  # not hex
        "ab" * 33,  # 66 characters
    ],
)
def test_f4_5_enroll_request_rejects_a_bad_fingerprint(bad: str) -> None:
    with pytest.raises(ValidationError):
        m.EnrollRequest(**{**VALID, "fingerprint_hash": bad})


@pytest.mark.parametrize(
    "bad",
    [
        base64.b64encode(os.urandom(31)).decode(),  # 31 bytes
        base64.b64encode(os.urandom(33)).decode(),  # 33 bytes
        base64.urlsafe_b64encode(b"\xfb" * 32).decode(),  # URL-safe alphabet (- _) is not accepted
        "not base64 at all",
        "",
    ],
)
def test_f4_5_enroll_request_rejects_a_public_key_that_is_not_32_bytes(bad: str) -> None:
    with pytest.raises(ValidationError):
        m.EnrollRequest(**{**VALID, "agent_pubkey": bad})


def test_f4_5_enroll_request_rejects_an_invalid_code() -> None:
    with pytest.raises(ValidationError, match="invalid_enroll_code"):
        m.EnrollRequest(**{**VALID, "code": "K7QM2XPU"})


def test_f4_5_enroll_request_rejects_an_oversized_code_before_parsing_it() -> None:
    with pytest.raises(ValidationError, match="string_too_long"):
        m.EnrollRequest(**{**VALID, "code": "K" * 10_000})


def test_f4_5_enroll_request_never_shows_the_code_in_logs() -> None:
    """The pairing code is a secret until used: repr()/str() (what loggers print) must not contain it."""
    req = m.EnrollRequest(**VALID)
    assert "K7QM" not in repr(req)
    assert "K7QM" not in str(req)


# --- ProfileBindRequest / ProfileBindResponse (T-110) ----------------------------------------


def test_f4_1_bind_request_normalizes_and_hides_the_code() -> None:
    req = m.ProfileBindRequest(code=" k7qm-2xpa ")
    assert req.model_dump() == {"code": "K7QM2XPA"}
    assert "K7QM" not in repr(req)


@pytest.mark.parametrize("bad", [{}, {"code": "K7QM2XPU"}, {"code": "K" * 17}, {"code": "K7QM2XPA", "child_id": "x"}])
def test_f4_1_bind_request_rejects_bad_input(bad: dict[str, str]) -> None:
    """An account name, a SID or a child id can never be smuggled in: only the code crosses the network."""
    with pytest.raises(ValidationError):
        m.ProfileBindRequest.model_validate(bad)


def test_f4_1_bind_response_tolerates_a_newer_server() -> None:
    child = uuid.uuid4()
    assert m.ProfileBindResponse.model_validate({"child_id": str(child), "later": 1}).child_id == child
    with pytest.raises(ValidationError):
        m.ProfileBindResponse.model_validate({})


# --- EnrollResponse --------------------------------------------------------------------------

# Fake: header.payload.signature, the signature is base64("signature"). Not a credential.
JWT = "eyJhbGciOiJFZERTQSIsImtpZCI6InRvay0xIn0.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"  # pragma: allowlist secret
REFRESH = "r" * 43  # secrets.token_urlsafe(32) → 43 URL-safe characters
RESPONSE = {
    "device_id": "0192f0c4-7a1e-7c3b-9a55-1f2e3d4c5b6a",
    "child_id": "0192f0c4-0000-7000-8000-000000000001",
    "access_token": JWT,
    "access_expires_in": 900,
    "refresh_token": REFRESH,
    "refresh_expires_in": 2_592_000,
    "server_pubkey": base64.b64encode(os.urandom(32)).decode(),
    "kid": "srv-2026-11",
    "server_time": "2026-11-29T09:15:02Z",
}


def test_f4_5_enroll_response_round_trip() -> None:
    resp = m.EnrollResponse.model_validate(RESPONSE)
    assert m.EnrollResponse.model_validate_json(resp.model_dump_json()) == resp
    assert resp.server_time.utcoffset() is not None and resp.server_time.utcoffset().total_seconds() == 0


def test_f4_5_old_agent_parses_a_newer_enroll_response() -> None:
    """The agent tolerates fields a newer server adds (e.g. the policy itself, a new lifetime)."""
    newer = {**RESPONSE, "policy": {"body": {}, "kid": "srv-2026-11", "sig": "x"}, "next_heartbeat_sec": 55}
    assert m.EnrollResponse.model_validate(newer) == m.EnrollResponse.model_validate(RESPONSE)


@pytest.mark.parametrize("missing", ["device_id", "access_token", "refresh_token", "server_pubkey", "kid"])
def test_f4_5_enroll_response_requires_every_field(missing: str) -> None:
    with pytest.raises(ValidationError, match="missing"):
        m.EnrollResponse.model_validate({k: v for k, v in RESPONSE.items() if k != missing})


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("access_token", "not-a-jwt"),  # a JWT has exactly 3 base64url parts
        ("access_token", "a.b.c.d"),
        ("access_token", "x" * 5000 + ".y.z"),  # far above any EdDSA JWT
        ("refresh_token", "r" * 42),
        ("refresh_token", "r" * 42 + "="),  # token_urlsafe() never pads
        ("server_pubkey", base64.b64encode(os.urandom(31)).decode()),
        ("kid", ""),
        ("kid", "k" * 33),  # policy.kid column is String(32)
        ("kid", "srv 2026"),
        ("access_expires_in", 0),
        ("refresh_expires_in", -1),
        ("server_time", "2026-11-29T09:15:02"),  # no time zone: the agent's trusted clock needs UTC
    ],
)
def test_f4_5_enroll_response_rejects_malformed_values(field: str, bad: object) -> None:
    with pytest.raises(ValidationError):
        m.EnrollResponse.model_validate({**RESPONSE, field: bad})


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("access_expires_in", "true"),  # bool is an int subclass: lax mode reads it as 1 second
        ("access_expires_in", '"900"'),  # a string, not a number
        ("access_expires_in", "900.0"),  # no floats in the protocol
        ("refresh_expires_in", "false"),
        ("refresh_expires_in", '"2592000"'),
        ("server_time", "0"),  # a Unix number would be read as 1970-01-01
        ("server_time", "1764407702"),
        ("server_time", '"0"'),  # even strict mode reads a digit string as a Unix time
        ("server_time", '"1764407702"'),
        ("server_time", "1.5"),
        ("server_time", "true"),
        ("server_time", '"2026-11-29"'),  # a date, not a date-time
        ("server_time", '"2026-11-29 09:15:02Z"'),  # RFC 3339 needs the "T"
    ],
)
def test_f4_5_enroll_response_does_not_coerce_wire_values(field: str, bad: str) -> None:
    """Parsed from JSON text as the agent does: a wrong type is rejected, never silently converted."""
    wire = json.dumps({**RESPONSE, field: "<BAD>"}).replace('"<BAD>"', bad)
    with pytest.raises(ValidationError):
        m.EnrollResponse.model_validate_json(wire)


@pytest.mark.parametrize("good", ["2026-11-29T09:15:02Z", "2026-11-29T16:15:02+07:00", "2026-11-29T09:15:02.123456Z"])
def test_f4_5_enroll_response_accepts_rfc3339_server_time(good: str) -> None:
    resp = m.EnrollResponse.model_validate_json(json.dumps({**RESPONSE, "server_time": good}))
    assert resp.server_time.utcoffset() is not None


@pytest.mark.parametrize("bad", ["true", '"900"', "900.0"])
def test_f4_5_token_pair_does_not_coerce_lifetimes(bad: str) -> None:
    """``/token/refresh`` answers a bare ``TokenPair``: same rules as ``EnrollResponse``."""
    pair = {k: RESPONSE[k] for k in ("access_token", "access_expires_in", "refresh_token", "refresh_expires_in")}
    for field in ("access_expires_in", "refresh_expires_in"):
        wire = json.dumps({**pair, field: "<BAD>"}).replace('"<BAD>"', bad)
        with pytest.raises(ValidationError):
            m.TokenPair.model_validate_json(wire)


def test_f4_5_enroll_response_never_shows_tokens_in_logs() -> None:
    resp = m.EnrollResponse.model_validate(RESPONSE)
    assert JWT not in repr(resp) and REFRESH not in repr(resp)
    assert JWT not in str(resp) and REFRESH not in str(resp)


def test_f4_5_enroll_response_exposes_the_server_public_key_bytes() -> None:
    resp = m.EnrollResponse.model_validate(RESPONSE)
    assert len(resp.server_pubkey_bytes()) == 32


# --- TokenRefreshRequest ---------------------------------------------------------------------

REFRESH_REQUEST = {"refresh_token": REFRESH}


def test_f4_5_token_refresh_request_round_trip() -> None:
    req = m.TokenRefreshRequest.model_validate(REFRESH_REQUEST)
    assert m.TokenRefreshRequest.model_validate_json(req.model_dump_json()) == req


def test_f4_5_token_refresh_request_rejects_unknown_fields() -> None:
    """The server finds the device from the stored token hash, never from the body (anti-IDOR)."""
    with pytest.raises(ValidationError, match="extra_forbidden"):
        m.TokenRefreshRequest.model_validate(REFRESH_REQUEST | {"device_id": "0192f0c4-0000-7000-8000-000000000001"})


@pytest.mark.parametrize(
    "bad",
    [
        "",
        REFRESH[:-1],  # 42 characters
        REFRESH + "r",  # 44 characters
        REFRESH[:-1] + "=",  # token_urlsafe() never pads
        REFRESH[:-1] + "+",  # standard base64, not URL-safe
        REFRESH[:-1] + "/",
        REFRESH[:-1] + "\n",  # 43 characters, one of them not in the alphabet
        REFRESH + "\n",  # Python's re would accept this: `$` matches before a trailing newline
    ],
)
def test_f4_5_token_refresh_request_rejects_malformed_tokens(bad: str) -> None:
    with pytest.raises(ValidationError):
        m.TokenRefreshRequest.model_validate({**REFRESH_REQUEST, "refresh_token": bad})


def test_f4_5_token_refresh_request_requires_the_token() -> None:
    with pytest.raises(ValidationError, match="missing"):
        m.TokenRefreshRequest.model_validate({})


def test_f4_5_token_refresh_request_never_shows_token_in_logs() -> None:
    """The refresh token is a 30-day bearer secret: printing the request must never reveal it."""
    req = m.TokenRefreshRequest.model_validate(REFRESH_REQUEST)
    assert REFRESH not in repr(req)
    assert REFRESH not in str(req)
