"""PreSessionCsrf: purpose binding, age, future tokens, tampering (spec T-085 §3.7, T-050 D11).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from ogk_server.auth.presession import LOGIN, PRE_COOKIE, PreSessionCsrf
from ogk_server.infra.clock import FixedClock


@pytest.fixture
def clock() -> FixedClock:
    clock = FixedClock(datetime(2026, 12, 17, 9, 0, tzinfo=UTC))
    clock.advance(timedelta(hours=1))  # monotonic = 3600 s
    return clock


@pytest.fixture
def csrf(clock: FixedClock) -> PreSessionCsrf:
    return PreSessionCsrf(clock, frozenset({LOGIN, "reset-request"}))


def test_issued_token_verifies_with_its_cookie_and_purpose(csrf: PreSessionCsrf, clock: FixedClock) -> None:
    cookie, token = csrf.issue(LOGIN)
    assert csrf.verify(LOGIN, cookie, token) == 0
    clock.advance(timedelta(seconds=5))
    assert csrf.verify(LOGIN, cookie, token) == 5  # the age, for T-085's 2-second time trap


def test_token_is_bound_to_its_form(csrf: PreSessionCsrf) -> None:
    cookie, token = csrf.issue("reset-request")
    assert csrf.verify(LOGIN, cookie, token) is None


def test_token_is_bound_to_its_cookie(csrf: PreSessionCsrf) -> None:
    _, token = csrf.issue(LOGIN)
    other_cookie, _ = csrf.issue(LOGIN)
    assert csrf.verify(LOGIN, other_cookie, token) is None


def test_token_expires_after_one_hour(csrf: PreSessionCsrf, clock: FixedClock) -> None:
    cookie, token = csrf.issue(LOGIN)
    clock.advance(timedelta(seconds=3600))
    assert csrf.verify(LOGIN, cookie, token) == 3600
    clock.advance(timedelta(seconds=1))
    assert csrf.verify(LOGIN, cookie, token) is None


def test_token_from_another_process_is_refused(clock: FixedClock) -> None:
    """``csrf_key`` lives in RAM: after a restart the open page needs a reload."""
    cookie, token = PreSessionCsrf(clock).issue(LOGIN)
    assert PreSessionCsrf(clock).verify(LOGIN, cookie, token) is None


def test_token_from_the_future_is_refused(clock: FixedClock) -> None:
    """A token whose ``issued`` is later than now (e.g. minted before a monotonic reset) is refused."""
    key = b"k" * 32
    later = FixedClock(clock.wall())
    later.advance(timedelta(hours=2))
    cookie, token = PreSessionCsrf(later, key=key).issue(LOGIN)
    assert PreSessionCsrf(clock, key=key).verify(LOGIN, cookie, token) is None


def test_changing_issued_breaks_the_mac(csrf: PreSessionCsrf, clock: FixedClock) -> None:
    """``issued`` is covered by the HMAC: the client cannot make an old token look new."""
    cookie, token = csrf.issue(LOGIN)
    clock.advance(timedelta(hours=2))
    now = base64.urlsafe_b64encode(int(clock.monotonic() * 1000).to_bytes(8, "big")).rstrip(b"=").decode()
    assert csrf.verify(LOGIN, cookie, f"{now}.{token.split('.')[1]}") is None


@pytest.mark.parametrize(
    "mangle",
    [
        lambda t: t + "x",
        lambda t: t[:-1],
        lambda t: t.replace(".", ""),
        lambda t: t + ".x",
        lambda t: "",
        lambda t: "." + t.split(".")[1],
        lambda t: t.split(".")[0] + ".",
        lambda t: t.split(".")[0] + "." + "A" * 43,
        lambda t: t.split(".")[0] + "==." + t.split(".")[1],
    ],
)
def test_tampered_tokens_are_refused(csrf: PreSessionCsrf, mangle: object) -> None:
    cookie, token = csrf.issue(LOGIN)
    assert csrf.verify(LOGIN, cookie, mangle(token)) is None  # type: ignore[operator]


@pytest.mark.parametrize("cookie", [None, "", "short", "!" * 43])
def test_missing_or_malformed_cookie_is_refused(csrf: PreSessionCsrf, cookie: str | None) -> None:
    _, token = csrf.issue(LOGIN)
    assert csrf.verify(LOGIN, cookie, token) is None


def test_missing_token_is_refused(csrf: PreSessionCsrf) -> None:
    cookie, _ = csrf.issue(LOGIN)
    assert csrf.verify(LOGIN, cookie, None) is None


def test_unknown_purpose_is_a_programming_error(csrf: PreSessionCsrf) -> None:
    with pytest.raises(ValueError, match="purpose"):
        csrf.issue("signup-request")
    with pytest.raises(ValueError, match="purpose"):
        csrf.verify("signup-request", "c", "t")


def test_cookie_strings() -> None:
    assert PreSessionCsrf.cookie("n") == f"{PRE_COOKIE}=n; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600"
    assert PreSessionCsrf.clear_cookie() == f"{PRE_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"


def test_repr_hides_the_key() -> None:
    key = b"\x01" * 32
    text = repr(PreSessionCsrf(FixedClock(datetime(2026, 1, 1, tzinfo=UTC)), key=key))
    assert key.hex() not in text and repr(key) not in text


def test_age_has_millisecond_steps(clock: FixedClock) -> None:
    """T-085 review #145: with whole seconds a page served at x.9 s looked 2 s old at (x+2).0 s."""
    csrf = PreSessionCsrf(clock)
    clock.advance(timedelta(milliseconds=900))
    cookie, token = csrf.issue(LOGIN)
    clock.advance(timedelta(milliseconds=1100))
    assert csrf.verify(LOGIN, cookie, token) == 1.1
