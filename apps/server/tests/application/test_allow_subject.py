"""AllowSubject: an approved `wrong_block` allows exactly the reported domain or app (NT3, spec T-048 D2).

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from ogk_core.domain.policy import ProcessInfo, Verdict
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.protocol.messages import PolicyBody
from ogk_server.application import rule_changes
from ogk_server.application.catalog import Catalog, CatalogEntry, Nt6List
from ogk_server.application.policy_changes import RuleLimitReached, is_noop
from ogk_server.application.policy_edit import default_policy_body
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.rule_changes import AllowSubject

SHA = "a" * 64
PRESETS = PresetCatalog(
    Catalog(
        (
            CatalogEntry("video.example", "domain", "entertainment", "limit"),
            CatalogEntry("arcade.exe", "app", "games", "block"),
        )
    ),
    Nt6List(frozenset({"school.example"})),
)


def _base(**fields: Any) -> dict[str, Any]:
    return {**default_policy_body(uuid.uuid4()), **fields}


def _valid(body: dict[str, Any]) -> dict[str, Any]:
    PolicyBody.model_validate(body, strict=True)  # what the agent would accept
    return body


def test_nt3_allow_new_domain_is_uncategorized() -> None:
    out = _valid(AllowSubject("games.example", PRESETS).apply(_base()))
    assert out["domains"] == [{"suffix": "games.example", "category": "uncategorized", "verdict": "allow"}]


def test_nt3_allow_domain_keeps_rule_category_then_catalog() -> None:
    rule = {"suffix": "games.example", "category": "games", "verdict": "block"}
    out = AllowSubject("games.example", PRESETS).apply(_base(domains=[rule]))
    assert out["domains"] == [{**rule, "verdict": "allow"}]
    out = AllowSubject("video.example", PRESETS).apply(_base())
    assert out["domains"] == [{"suffix": "video.example", "category": "entertainment", "verdict": "allow"}]


def test_nt3_allow_app_changes_the_name_rule_never_a_hash_rule() -> None:
    """Review #142, option B: a hash rule is the parent's choice for one exact file and stays as it is."""
    by_hash = {"sha256": SHA, "name": "Game.exe", "category": "games", "verdict": "block"}
    by_name = {"sha256": None, "name": "game.exe", "category": "games", "verdict": "limit"}
    other = {"sha256": None, "name": "chat.exe", "category": "social", "verdict": "block"}
    out = _valid(AllowSubject("game.exe", PRESETS).apply(_base(apps=[by_hash, by_name, other])))
    assert out["apps"] == [by_hash, {**by_name, "verdict": "allow"}, other]


@pytest.mark.parametrize("agent_hash", [None, SHA])
def test_nt3_allow_app_stays_behind_a_hash_block_of_the_same_name(agent_hash: str | None) -> None:
    """Review #142 round 2: the by-name allow goes after every by-hash rule of that name.

    Without a hash yet (file over the size limit, hash timeout) the PC takes the first name match, so a
    by-name allow in front of a by-hash block would let the file run. Behind it, the hash block keeps
    winning with or without the hash, as doc 04 says.
    """
    by_name = {"sha256": None, "name": "game.exe", "category": "games", "verdict": "block"}
    by_hash = {"sha256": SHA, "name": "Game.exe", "category": "games", "verdict": "block"}
    other = {"sha256": None, "name": "chat.exe", "category": "social", "verdict": "block"}
    out = _valid(AllowSubject("game.exe", PRESETS).apply(_base(apps=[by_name, by_hash, other])))
    assert out["apps"] == [by_hash, {**by_name, "verdict": "allow"}, other]
    decision = parse_policy_body(out).evaluate_app(ProcessInfo("GAME.EXE", agent_hash))
    assert decision.verdict is Verdict.BLOCK


def test_nt3_allow_app_with_no_hash_rule_keeps_its_place() -> None:
    by_name = {"sha256": None, "name": "game.exe", "category": "games", "verdict": "block"}
    other_hash = {"sha256": SHA, "name": "chat.exe", "category": "social", "verdict": "block"}
    out = AllowSubject("game.exe", PRESETS).apply(_base(apps=[by_name, other_hash]))
    assert out["apps"] == [{**by_name, "verdict": "allow"}, other_hash]
    assert parse_policy_body(out).evaluate_app(ProcessInfo("game.exe", None)).verdict is Verdict.ALLOW


def test_nt3_allow_app_next_to_a_hash_block_adds_a_name_rule() -> None:
    by_hash = {"sha256": SHA, "name": "arcade.exe", "category": "games", "verdict": "block"}
    out = _valid(AllowSubject("arcade.exe", PRESETS).apply(_base(apps=[by_hash])))
    assert out["apps"] == [by_hash, {"sha256": None, "name": "arcade.exe", "category": "games", "verdict": "allow"}]


def test_nt3_allow_new_app_by_name_with_catalog_category() -> None:
    out = _valid(AllowSubject("arcade.exe", PRESETS).apply(_base()))
    assert out["apps"] == [{"sha256": None, "name": "arcade.exe", "category": "games", "verdict": "allow"}]
    out = AllowSubject("tool.exe", PRESETS).apply(_base())
    assert out["apps"] == [{"sha256": None, "name": "tool.exe", "category": "uncategorized", "verdict": "allow"}]


def test_nt3_allow_already_allowed_is_noop() -> None:
    body = _base(domains=[{"suffix": "games.example", "category": "games", "verdict": "allow"}])
    assert is_noop(AllowSubject("games.example", PRESETS), body)


def test_nt3_allow_respects_the_rule_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rule_changes, "MAX_CUSTOM_DOMAINS", 0)
    with pytest.raises(RuleLimitReached):
        AllowSubject("games.example", PRESETS).apply(_base())
