"""Composition root: the services T-050 adds are built at startup, and unsafe secrets stop it.

Owner: SV-Server · Task: T-050, T-051
"""

from __future__ import annotations

from pathlib import Path

import pytest
import structlog
from fastapi import FastAPI
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.catalog_loader import CatalogError
from ogk_server.infra.logging_setup import keep_allowed_keys
from ogk_server.main import create_app
from ogk_server.settings import KeyFileError, Settings


async def test_startup_builds_the_email_hasher(app: FastAPI) -> None:
    assert isinstance(app.state.email_hasher, EmailHasher)


async def test_server_does_not_start_without_the_lookup_key(settings: Settings) -> None:
    settings.lookup_key_file.unlink()
    app = create_app(settings)
    with pytest.raises(KeyFileError, match="not found"):
        async with app.router.lifespan_context(app):
            pass


async def test_f5_server_does_not_start_without_the_data_key(settings: Settings) -> None:
    settings.data_key_file.unlink()
    app = create_app(settings)
    with pytest.raises(KeyFileError, match="not found"):
        async with app.router.lifespan_context(app):
            pass


async def test_logging_is_configured_while_the_server_runs_and_restored_after(settings: Settings) -> None:
    before = structlog.get_config()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        assert keep_allowed_keys in structlog.get_config()["processors"]
    assert structlog.get_config() == before


async def test_f2_4_startup_loads_the_catalog_and_the_nt6_list(app: FastAPI) -> None:
    preset_catalog = app.state.preset_catalog
    assert preset_catalog.catalog.entries
    assert preset_catalog.nt6.protects("moet.gov.vn")  # data/nt6_allowlist.json
    assert set(preset_catalog.presets) == {"6-11"}


async def test_f2_4_server_does_not_start_with_a_broken_catalog(settings: Settings, tmp_path: Path) -> None:
    broken = tmp_path / "categories.csv"
    broken.write_text("domain_or_exe,category,age_preset_6_11\nx.example,cooking,allow\n", encoding="utf-8")
    app = create_app(settings.model_copy(update={"categories_file": broken}))
    with pytest.raises(CatalogError, match="line 2"):
        async with app.router.lifespan_context(app):
            pass


@pytest.mark.parametrize(("host", "notices"), [("mail.ogk.test", True), ("smtp.gmail.com", False), (None, False)])
async def test_f5_notice_mail_never_goes_through_gmail(settings: Settings, host: str | None, notices: bool) -> None:
    """The team's only third-party exception is signup and password-reset mail (CLAUDE.md, PRIVACY section 2)."""
    mail = {"smtp_host": host, "smtp_from": "ogk@ogk.test", "operator_contact": "0123"} if host else {}
    app = create_app(settings.model_copy(update=mail))
    async with app.router.lifespan_context(app):
        assert (app.state.mail_outbox is not None) is (host is not None)
        assert (app.state.notice_outbox is not None) is notices
