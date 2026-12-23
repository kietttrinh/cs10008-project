"""Test offline public suffix matching. Owner: SV-Client · Task: T-103."""

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_core.domain.registrable import PublicSuffixes, registrable_domain

_SNAPSHOT = Path(__file__).resolve().parents[3] / "data" / "public_suffix_snapshot.dat"
_SUFFIXES = PublicSuffixes.parse("example\ntest\n*.test\n!www.test\nprivate.invalid\nxn--bcher-kva.invalid")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a.b.co.uk", "b.co.uk"),
        ("x.github.io", "x.github.io"),
        ("www.ck", "www.ck"),
        ("a.b.ck", "a.b.ck"),
        ("b.ck", None),
    ],
)
def test_nt2_etld_plus_one_offline(name: str, expected: str | None) -> None:
    assert registrable_domain(name, PublicSuffixes.parse(_SNAPSHOT.read_text(encoding="utf-8"))) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("WWW.News.Example.", "news.example"),
        ("a.www.test", "www.test"),
        ("a.x.test", "a.x.test"),
        ("a.x.private.invalid", "x.private.invalid"),
        ("a.xn--bcher-kva.invalid", "a.xn--bcher-kva.invalid"),
        ("a.invalid", None),
        ("example", None),
        ("localhost", None),
        ("", None),
        ("a..example", None),
        ("a.example..", None),
        ("a_b.example", None),
        ("-a.example", None),
        ("a-.example", None),
        ("ſ.example", None),
        ("127.0.0.1", None),
        ("::1", None),
        ("a" * 64 + ".example", None),
        (("a" * 63 + ".") * 4 + "example", None),
    ],
)
def test_registrable_with_injected_rules(name: str, expected: str | None) -> None:
    assert registrable_domain(name, _SUFFIXES) == expected


def test_registrable_matches_unicode_suffix_rules_against_punycode_names() -> None:
    suffixes = PublicSuffixes.parse("invalid\nbücher.invalid")
    # The more specific rule must win even though the shorter suffix also matches.
    assert registrable_domain("xn--bcher-kva.invalid", suffixes) is None
    assert registrable_domain("www.shop.xn--bcher-kva.invalid", suffixes) == "shop.xn--bcher-kva.invalid"


_LABEL = st.text(alphabet="aAbB012-", min_size=1, max_size=6)
_NAMES = st.one_of(
    st.text(),
    st.tuples(st.lists(_LABEL, min_size=1, max_size=5), st.sampled_from(["example", "test"])).map(
        lambda parts: ".".join([*parts[0], parts[1]])
    ),
    st.just("a.www.test."),
)


@given(_NAMES)
def test_registrable_is_exactly_one_label_above_the_public_suffix(name: str) -> None:
    result = registrable_domain(name, _SUFFIXES)
    if result is None:
        return
    labels = result.split(".")
    assert (name.lower().removesuffix(".").split(".")[-len(labels) :]) == labels
    # In this list only the wildcard under "test" adds a second suffix label.
    suffix_size = 2 if labels[-1] == "test" and labels[-2] != "www" else 1
    assert len(labels) == suffix_size + 1
