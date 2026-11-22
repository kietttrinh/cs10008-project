"""Contract B (server ↔ dashboard). Owner: SV-Server + SV-UI."""

from fastapi.testclient import TestClient
from ogk_server.main import app
from ogk_server.web.viewmodels import load_child_today


def test_fixture_matches_viewmodel():
    vm = load_child_today()
    assert vm.used_sec <= vm.quota_sec and vm.top_apps[0].category == "games"
    assert {i.category for i in vm.top_domains} <= {
        "education",
        "entertainment",
        "social",
        "games",
        "adult",
        "uncategorized",
    }


def test_healthz_and_demo_route():
    c = TestClient(app)
    assert c.get("/healthz").json() == {"status": "ok"}
    assert c.get("/web/demo/child-today").json()["name"] == "An"
