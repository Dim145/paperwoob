"""A small browser on top of Starlette's TestClient for the interface tests.

It keeps cookies, sends the Origin header of the page like a browser does,
and remembers the CSRF token of the last HTML page it received.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from typing import Any

import pyotp
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from paperwoob.web.context import Services

ORIGIN = "http://localhost"
_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
_HX_RE = re.compile(r'hx-headers=\'\{"X-CSRF-Token": "([^"]+)"\}\'')


def strong_password() -> str:
    """Generated for each run (never a committed secret)."""
    return "Correct horse " + secrets.token_hex(6) + " battery"


class Browser:
    def __init__(self, app: FastAPI, *, base_url: str = ORIGIN, **kwargs: Any) -> None:
        self.app = app
        self.client = TestClient(app, base_url=base_url, follow_redirects=False, **kwargs)
        self.origin = base_url
        self.csrf = ""
        #: Replaced by the ``totp_clock`` fixture in tests that log in several times.
        self.totp_code: Callable[[str], str] = lambda secret: str(pyotp.TOTP(secret).now())

    @property
    def services(self) -> Services:
        value = self.app.state.services
        assert isinstance(value, Services)
        return value

    def _remember(self, response: Response) -> Response:
        if response.headers.get("content-type", "").startswith("text/html"):
            match = _CSRF_RE.search(response.text) or _HX_RE.search(response.text)
            if match:
                self.csrf = match.group(1)
        return response

    def get(self, url: str, **kwargs: Any) -> Response:
        return self._remember(self.client.get(url, **kwargs))

    def post(
        self,
        url: str,
        data: dict[str, Any] | None = None,
        *,
        csrf: bool = True,
        headers: dict[str, str] | None = None,
    ) -> Response:
        form = dict(data or {})
        if csrf and "csrf_token" not in form:
            form["csrf_token"] = self.csrf
        sent = {"Origin": self.origin, **(headers or {})}
        return self._remember(self.client.post(url, data=form, headers=sent))

    def follow(self, response: Response) -> Response:
        assert response.status_code in {302, 303}, response.text[:500]
        return self.get(response.headers["location"])

    # ------------------------------------------------------------------ flows

    def install_token(self) -> str:
        token = self.services.install_token._token
        assert token
        return token

    def setup_admin(self, username: str, password: str) -> None:
        self.get("/setup")
        response = self.post("/setup", {"token": self.install_token()})
        assert response.headers["location"] == "/setup/admin"
        self.get("/setup/admin")
        response = self.post(
            "/setup/admin", {"username": username, "password": password, "confirm": password}
        )
        assert response.headers["location"] == "/setup/totp", response.text[:500]

    def enrollment_secret(self) -> str:
        page = self.get(self._last_totp_page).text
        key = re.search(r'name="enrollment" value="([^"]+)"', page)
        assert key
        stored = self.services.enrollments.get(key.group(1))
        assert stored
        self._enrollment_key = key.group(1)
        return stored[1]

    _last_totp_page = "/setup/totp"
    _enrollment_key = ""

    def enable_totp(self, page: str = "/setup/totp") -> tuple[str, list[str]]:
        self._last_totp_page = page
        secret = self.enrollment_secret()
        response = self.post(
            page, {"enrollment": self._enrollment_key, "code": pyotp.TOTP(secret).now()}
        )
        assert response.status_code == 200, response.text[:500]
        codes = re.findall(r"<li>([A-Z0-9]{5}(?:-[A-Z0-9]{5}){3})</li>", response.text)
        assert len(codes) == 10
        return secret, codes

    def logout(self) -> None:
        """Like a user: from a page of the interface (its CSRF token)."""
        page = self.get("/security")
        if page.status_code == 200:
            assert self.post("/logout").status_code == 303

    def login(self, username: str, password: str, totp_secret: str | None = None) -> Response:
        self.get("/login")
        response = self.post("/login", {"username": username, "password": password})
        if totp_secret is not None and response.headers.get("location") == "/login/totp":
            self.get("/login/totp")
            response = self.post("/login/totp", {"code": self.totp_code(totp_secret)})
        return response
