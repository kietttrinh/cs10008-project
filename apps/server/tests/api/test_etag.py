"""ETag of a policy version and the If-None-Match check (RFC 9110 §8.8.3, §13.1.2).

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid

import pytest
from ogk_server.api.etag import MAX_IF_NONE_MATCH, if_none_match_hits, policy_etag


def test_f4_6_policy_etag_is_the_quoted_version() -> None:
    assert policy_etag(3) == '"v3"'


@pytest.mark.parametrize(
    "header",
    ['"v3"', 'W/"v3"', '"v1", "v3"', '"v1","v3"', ' "v1" ,W/"v3" ', "*", '"v1", "v3", "v7"'],
    ids=["strong", "weak", "list", "list no space", "spaces and weak", "star", "middle of a list"],
)
def test_f4_6_if_none_match_variants(header: str) -> None:
    """Weak comparison: ``W/`` is ignored on both sides; any tag of the list may match."""
    assert if_none_match_hits(header, '"v3"')


@pytest.mark.parametrize(
    "header",
    [None, "", '"v2"', '"v30"', '"3"', "v3", '"V3"', '"v3', 'w/"v3"', '"v3,x"', ","],
    ids=[
        "absent",
        "empty",
        "older",
        "prefix only",
        "no v",
        "unquoted",
        "case differs",
        "unterminated",
        "lower-case weak prefix",
        "comma inside a tag",
        "only a comma",
    ],
)
def test_f4_6_if_none_match_misses(header: str | None) -> None:
    assert not if_none_match_hits(header, '"v3"')


def test_f4_6_if_none_match_too_long_is_ignored() -> None:
    """A huge header is not parsed at all: the agent simply gets the full policy (200)."""
    header = ", ".join(['"v3"'] * 300)
    assert len(header) > MAX_IF_NONE_MATCH
    assert not if_none_match_hits(header, '"v3"')


@pytest.mark.parametrize("header", ['"v3-gzip"', 'W/"v3-zstd"', '"v3-br"', '"v1", "v3-gzip"'])
def test_f4_6_if_none_match_tolerates_a_compression_suffix(header: str) -> None:
    """A proxy that compresses the 200 (Caddy ``encode``) may tag it ``"v3-gzip"``; the agent may echo that.

    Without this, every check would be a full 200 and the 304 path dead (net review T-012 I-1).
    """
    assert if_none_match_hits(header, '"v3"')


@pytest.mark.parametrize(
    "header",
    ['"x,*,y"', '"x,*"', '"*"', '*, "v1"', '"v1", *', '"v1",*,"v2"', '"a,"v3"'],
    ids=[
        "star in a tag",
        "star ends a tag",
        "quoted star",
        "star then a tag",
        "tag then star",
        "star in a list",
        "stray quote",
    ],
)
def test_f4_6_if_none_match_star_only_alone_and_commas_inside_quotes_stay(header: str) -> None:
    """RFC 9110 §13.1.2: ``*`` is the whole value, never a list member; a comma inside quotes is not a separator."""
    assert not if_none_match_hits(header, '"v3"')


def test_f4_6_if_none_match_split_outside_quotes_still_finds_a_later_tag() -> None:
    assert if_none_match_hits('"a,b", "v3"', '"v3"')
    assert if_none_match_hits(" * ", '"v3"')


@pytest.mark.parametrize("header", ['"v3-foo"', '"v3-gzip-gzip"', '"v30-gzip"', '"-gzip"'])
def test_f4_6_if_none_match_other_suffixes_miss(header: str) -> None:
    assert not if_none_match_hits(header, '"v3"')


# --- Revision 2: per-child form (spec T-012 §2, T-084 §3.2) ---------------------------------

CHILD = uuid.UUID("0192aaa1-0000-7000-8000-000000000001")
OTHER = uuid.UUID("0192bbb2-0000-7000-8000-000000000002")


def test_f4_6_policy_etag_per_child_has_the_child_prefix() -> None:
    assert policy_etag(41, CHILD) == f'"{CHILD}:v41"'
    assert policy_etag(41) == '"v41"'  # no child_id in the request: revision 1 form, unchanged


def test_f4_6_per_child_etag_matches_itself_in_every_variant() -> None:
    tag = policy_etag(5, CHILD)
    for header in (tag, f"W/{tag}", f'"x", {tag}', "*", f'"{CHILD}:v5-gzip"'):
        assert if_none_match_hits(header, tag), header


def test_f4_6_etag_forms_do_not_cross() -> None:
    """A bare ``"v5"`` is never taken for a child's tag, and one child's tag never for another's."""
    assert not if_none_match_hits('"v5"', policy_etag(5, CHILD))
    assert not if_none_match_hits(policy_etag(5, CHILD), policy_etag(5))
    assert not if_none_match_hits(policy_etag(5, OTHER), policy_etag(5, CHILD))
    assert not if_none_match_hits(policy_etag(4, CHILD), policy_etag(5, CHILD))
