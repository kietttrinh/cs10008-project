"""The fixture pages exist only with ``OGK_ENV=dev`` (spec T-104 §2.1, §3.3).

Owner: SV-Server · Task: T-104
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from ogk_server.main import create_app

DEMO_COOKIE = {"ogk_demo_csrf": "a-demo-token-of-16+"}
DEMO_PATHS = ("child-today", "login", "schedule", "rules", "today", "report-week")


def _app(monkeypatch: pytest.MonkeyPatch, env: str | None) -> FastAPI:
    if env is None:
        monkeypatch.delenv("OGK_ENV", raising=False)
    else:
        monkeypatch.setenv("OGK_ENV", env)
    return create_app()


def _switch_with_demo_cookie(client: TestClient) -> int:
    headers = {"X-CSRF-Token": DEMO_COOKIE["ogk_demo_csrf"], "X-Requested-With": "fetch"}
    return client.post("/web/prefs/locale", headers=headers, data={"locale": "en"}).status_code


@pytest.mark.parametrize("env", [None, "prod", "DEV"])
def test_f5_demo_routes_only_in_dev(monkeypatch: pytest.MonkeyPatch, env: str | None) -> None:
    client = TestClient(_app(monkeypatch, env), cookies=DEMO_COOKIE)
    for path in DEMO_PATHS:
        assert client.get(f"/web/demo/{path}").status_code == 404, path
    assert client.post("/web/demo/schedule", data={}).status_code == 404
    assert client.get("/web/static/dashboard.css").status_code == 200
    assert _switch_with_demo_cookie(client) == 403  # a double-submit cookie proves nothing outside the demo


def test_f5_demo_routes_served_in_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(_app(monkeypatch, "dev"), cookies=DEMO_COOKIE)
    for path in DEMO_PATHS:
        assert client.get(f"/web/demo/{path}").status_code == 200, path
    assert _switch_with_demo_cookie(client) == 200
