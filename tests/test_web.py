from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from paperwoob.config import Settings, load_settings
from paperwoob.db.engine import create_db_engine
from paperwoob.web.app import create_app
from paperwoob.web.middleware import CONTENT_SECURITY_POLICY, HostCheckMiddleware


@pytest.fixture
def client(settings: Settings, engine: Engine) -> TestClient:
    return TestClient(create_app(settings, engine), base_url="http://localhost")


def test_healthz_ok(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.text == "ok"
    assert response.headers["content-type"].startswith("text/plain")


def test_healthz_reports_unavailable_database(settings: Settings, tmp_path: Path) -> None:
    broken = tmp_path / "not-a-db"
    broken.write_bytes(b"this is not sqlite" * 100)
    broken_engine = create_db_engine(broken)
    app = create_app(settings, broken_engine)
    response = TestClient(app, base_url="http://localhost").get("/healthz")
    broken_engine.dispose()
    assert response.status_code == 503
    assert response.text == "unavailable"


def test_security_headers(client: TestClient) -> None:
    headers = client.get("/healthz").headers
    assert headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert "script-src 'self'" in headers["content-security-policy"]
    assert "'unsafe-inline'" not in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in headers["permissions-policy"]
    assert headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in headers
    assert "server" not in headers


def test_hsts_only_over_https(settings: Settings, engine: Engine) -> None:
    client = TestClient(create_app(settings, engine), base_url="https://localhost")
    assert "max-age=" in client.get("/healthz").headers["strict-transport-security"]


def test_unknown_host_is_rejected(client: TestClient) -> None:
    response = client.get("/anything", headers={"Host": "evil.example"})
    assert response.status_code == 400
    assert "evil.example" not in response.text
    # Security headers are present even on the rejection.
    assert response.headers["x-content-type-options"] == "nosniff"


def test_missing_host_is_rejected(client: TestClient) -> None:
    response = client.get("/anything", headers={"Host": ""})
    assert response.status_code == 400


def test_healthz_is_exempt_from_host_check(client: TestClient) -> None:
    """The container HEALTHCHECK must work whatever PAPERWOOB_ALLOWED_HOSTS says."""
    response = client.get("/healthz", headers={"Host": "evil.example"})
    assert response.status_code == 200
    assert response.text == "ok"


def test_host_exemption_is_exact(client: TestClient) -> None:
    for path in ("/healthz/", "/healthz/x", "/HEALTHZ"):
        assert client.get(path, headers={"Host": "evil.example"}).status_code == 400
    assert client.post("/healthz", headers={"Host": "evil.example"}).status_code == 400


def test_api_docs_are_disabled(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_configured_host_is_accepted(base_env: dict[str, str], engine: Engine) -> None:
    settings = load_settings({**base_env, "PAPERWOOB_BASE_URL": "https://pw.home.lan"})
    client = TestClient(create_app(settings, engine), base_url="https://pw.home.lan")
    assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("localhost", True),
        ("LOCALHOST:8080", True),
        ("pw.home.lan", True),
        ("a.b.example.org", True),
        ("example.org", False),
        ("localhost.evil.example", False),
        ("evil.example:localhost", False),
        ("localhost:evil", False),
        ("localhost:", True),
        ("[::1]x", False),
        ("[::1]:8080", True),
        ("[::1", False),
        ("", False),
    ],
)
def test_host_matching(host: str, allowed: bool) -> None:
    middleware = HostCheckMiddleware(
        app=None,  # type: ignore[arg-type]
        allowed_hosts=("localhost", "pw.home.lan", "*.example.org", "[::1]"),
    )
    assert middleware.is_allowed(host) is allowed
