"""Agent ↔ server contract: pairing messages (F4.5). Owner: SV-Server · Review: SV-Client · Task: T-011."""

import base64
import os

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
