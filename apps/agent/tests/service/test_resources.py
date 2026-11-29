"""Exercise real resource files in provisioned and checkout layouts."""

from pathlib import Path

import pytest


def test_nt6_allowlist_prefers_provisioned_file_then_searches_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ogk_agent.service import resources

    provisioned = tmp_path / "provisioned"
    checkout = tmp_path / "checkout"
    packaged_file = checkout / "apps" / "agent" / "ogk_agent" / "service" / "resources.py"
    monkeypatch.setattr(resources, "__file__", str(packaged_file))
    (checkout / "data").mkdir(parents=True)
    provisioned.mkdir()
    (checkout / "data" / "nt6_allowlist.json").write_text('{"domains":["checkout.test"]}', encoding="utf-8")
    override = provisioned / "nt6_allowlist.json"
    override.write_text('{"domains":["override.test","override.test"]}', encoding="utf-8")

    assert resources.find_nt6_allowlist(provisioned) == frozenset({"override.test"})
    override.unlink()
    assert resources.find_nt6_allowlist(provisioned) == frozenset({"checkout.test"})
    (checkout / "data" / "nt6_allowlist.json").unlink()
    monkeypatch.setattr(resources, "_checkout_allowlists", lambda: iter(()))
    assert resources.find_nt6_allowlist(provisioned) == frozenset()


def test_nt6_allowlist_uses_service_data_dir_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service import resources

    (tmp_path / "nt6_allowlist.json").write_text('{"domains":["override.test"]}', encoding="utf-8")
    monkeypatch.setattr(resources, "service_data_dir", lambda: tmp_path, raising=False)
    assert resources.find_nt6_allowlist() == frozenset({"override.test"})
