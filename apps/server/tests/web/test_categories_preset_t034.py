"""Owner: SV-UI · Task: T-034 — Effective-decision checks for data/categories.csv under PRESET_6_11."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

from ogk_core.domain.policy import Policy, ProcessInfo, Verdict
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_server.application.policy_edit import default_policy_body, next_body
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.rule_changes import ApplyPreset
from ogk_server.infra.catalog_loader import load_catalog, load_nt6

REPO = Path(__file__).resolve().parents[4]
CATEGORIES_CSV = REPO / "data" / "categories.csv"
NT6_ALLOWLIST_JSON = REPO / "data" / "nt6_allowlist.json"

SEARCH_ENGINE_HOSTS = ("google.com", "google.com.vn", "bing.com", "duckduckgo.com")
ESSENTIAL_APPS = ("msedge.exe", "chrome.exe", "firefox.exe", "notepad.exe", "explorer.exe")
ZALO_DOMAINS = ("zalo.me", "chat.zalo.me")
ZALO_APPS = ("zalo.exe",)


def _build_preset_6_11_policy() -> tuple[Policy, PresetCatalog]:
    catalog = load_catalog(CATEGORIES_CSV)
    nt6 = load_nt6(NT6_ALLOWLIST_JSON)
    source = PresetCatalog(catalog=catalog, nt6=nt6)
    base = default_policy_body(uuid.uuid4())
    body = next_body(
        base,
        ApplyPreset("6-11", source),
        policy_id=uuid.uuid4(),
        version=1,
        issued_at=datetime(2026, 1, 1, tzinfo=UTC),
        display="Parent",
    )
    return parse_policy_body(body), source


def test_f2_4_preset_6_11_effective_decisions_allow_essential_and_zalo() -> None:
    policy, source = _build_preset_6_11_policy()
    catalog_domains = {entry.key for entry in source.catalog.domains}
    nt6_in_catalog = sorted(suffix for suffix in source.nt6.suffixes if suffix in catalog_domains)
    assert nt6_in_catalog, "categories.csv must include NT6 allowlist domains"

    for domain in (*nt6_in_catalog, *SEARCH_ENGINE_HOSTS, *ZALO_DOMAINS):
        decision = policy.evaluate_domain(domain)
        assert decision.verdict == Verdict.ALLOW, f"{domain!r} expected ALLOW under 6-11 preset, got {decision}"

    for exe in (*ESSENTIAL_APPS, *ZALO_APPS):
        decision = policy.evaluate_app(ProcessInfo(exe, None))
        assert decision.verdict == Verdict.ALLOW, f"{exe!r} expected ALLOW under 6-11 preset, got {decision}"


def test_f2_4_preset_6_11_effective_decisions_block_adult() -> None:
    policy, source = _build_preset_6_11_policy()
    adult_domains = [entry.key for entry in source.catalog.domains if entry.category == "adult"]
    assert adult_domains, "categories.csv must include simulated adult domains"

    for domain in adult_domains:
        decision = policy.evaluate_domain(domain)
        assert decision.verdict == Verdict.BLOCK, f"Adult domain {domain!r} must be BLOCK, got {decision}"
