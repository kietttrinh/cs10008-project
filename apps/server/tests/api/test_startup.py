"""Composition root: the services T-050 adds are built at startup, and unsafe secrets stop it.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from ogk_server.auth.email_lookup import EmailHasher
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
