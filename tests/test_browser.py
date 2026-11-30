"""Interface tests in a real browser (spec 12.1, Playwright).

The application runs in a real HTTP server (uvicorn, in a thread) with the
fake module installed and a simulated Paperless; Chromium drives the critical
journeys: setup wizard, account creation, synchronisation, the 2FA window,
module pages, and the phone layout (EF-67). Every page must load without a
console error, which includes any Content-Security-Policy violation.

Skipped when Chromium is not installed (``uv run playwright install
chromium``), unless ``PAPERWOOB_BROWSER_TESTS=required`` (CI).
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from conftest import FAKE_MODULES
from fake_paperless import FakePaperless
from paperwoob.accounts import AccountService
from paperwoob.config import Settings
from paperwoob.db.models import Account
from paperwoob.enums import AccountStatus
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault
from paperwoob.web.app import create_app
from test_web_pages import installed, paperless, runner, web_engine, web_settings

sys.path.insert(0, str(FAKE_MODULES))
from paperwoob_fake.module import expected_otp

__all__ = ["installed", "paperless", "runner", "web_engine", "web_settings"]

playwright_api = pytest.importorskip("playwright.sync_api")
PASSWORD = "Browser test " + os.urandom(6).hex() + " password"


def _unavailable(reason: str) -> None:
    if os.environ.get("PAPERWOOB_BROWSER_TESTS") == "required":
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def chromium() -> Iterator[Any]:
    try:
        playwright = playwright_api.sync_playwright().start()
    except Exception as exc:  # noqa: BLE001 - the driver cannot run here
        _unavailable(f"Playwright cannot start ({str(exc).splitlines()[0]})")
    try:
        browser = playwright.chromium.launch()
    except playwright_api.Error as exc:
        playwright.stop()
        _unavailable(f"Chromium is not installed ({exc.message.splitlines()[0]})")
    yield browser
    browser.close()
    playwright.stop()


@dataclass
class Live:
    url: str
    app: Any
    runner: SyncRunner

    @property
    def install_token(self) -> str:
        token = self.app.state.services.install_token._token
        assert token
        return str(token)


@pytest.fixture
def live(
    web_settings: Settings,
    web_engine: Engine,
    runner: SyncRunner,
    paperless: FakePaperless,
    installed: Path,
) -> Iterator[Live]:
    # Bound here and handed over: no other process can take the port meanwhile.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    app = create_app(web_settings, web_engine, runner=runner)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started
    yield Live(f"http://localhost:{port}", app, runner)
    app.state.services.interactions.cancel_all()
    server.should_exit = True
    thread.join(10)
    sock.close()
    assert not thread.is_alive(), "the server did not stop"


@pytest.fixture
def page(chromium: Any, live: Live) -> Iterator[Any]:
    context = chromium.new_context(base_url=live.url, locale="en-GB")
    page = context.new_page()
    problems = _watch(page)
    yield page
    context.close()
    assert not problems, problems


def _watch(page: Any) -> list[str]:
    """Console errors (CSP violations included), page errors, HTTP errors."""
    problems: list[str] = []
    page.on("console", lambda msg: problems.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.on(
        "response",
        lambda r: problems.append(f"{r.status} {r.url}") if r.status >= 400 else None,
    )
    return problems


def _set_up(page: Any, live: Live) -> None:
    page.goto("/")
    page.wait_for_url("**/setup")
    page.fill("#f-token", live.install_token)
    page.get_by_role("button", name="Continue").click()
    page.wait_for_url("**/setup/admin")
    page.fill("#f-username", "admin")
    page.fill("#f-password", PASSWORD)
    page.fill("#f-confirm", PASSWORD)
    page.get_by_role("button", name="Create the administrator").click()
    page.wait_for_url("**/setup/totp")
    page.get_by_role("link", name="Skip for now").click()
    page.wait_for_url("**/setup/paperless")
    page.locator("a[href='/setup/done']").first.click()
    page.wait_for_url("**/setup/done")
    page.get_by_role("link", name="Go to the dashboard").click()
    page.wait_for_url(live.url + "/")


def test_setup_then_first_account_and_synchronisation(
    page: Any, live: Live, fake_login: str
) -> None:
    _set_up(page, live)
    page.get_by_role("link", name="Accounts").first.click()
    page.get_by_role("link", name="Add an account").first.click()
    page.get_by_role("button", name="Continue").click()  # the installed fake module
    page.fill("#f-name", "Phone operator")
    page.fill("input[name='p-login']", fake_login)
    page.fill("input[name='p-password']", "pw-" + fake_login)
    page.get_by_role("button", name="Test the connection").click()
    page.get_by_text("Login succeeded").wait_for()
    page.get_by_role("button", name="Save").click()
    page.wait_for_url("**/accounts/*")
    page.get_by_role("heading", name="Phone operator").wait_for()

    page.get_by_role("button", name="Synchronise now").click()
    page.get_by_text("Synchronisation started").wait_for()
    assert live.runner.wait_idle(60)
    page.reload()
    page.get_by_role("heading", name="Latest documents").wait_for()
    assert page.locator("table.table tbody tr").count() > 0


def test_two_factor_login_window(
    page: Any, live: Live, web_engine: Engine, web_settings: Settings, fake_login: str
) -> None:
    _set_up(page, live)
    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Payroll",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "scenario": "otp"},
        )
        account.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        account_id = account.id
    page.goto(f"/accounts/{account_id}")
    page.get_by_role("button", name="Log in").first.click()
    dialog = page.get_by_role("dialog")
    dialog.wait_for()
    assert page.locator(".shell").get_attribute("inert") is not None
    # HTMX asks the server until the website's question arrives.
    code = dialog.get_by_label("Code received by SMS")
    code.wait_for(timeout=30_000)
    assert code.evaluate("element => element === document.activeElement")
    code.fill(expected_otp(fake_login))
    dialog.get_by_role("button", name="Send").click()
    page.get_by_role("heading", name="Connected").wait_for(timeout=60_000)
    assert live.runner.wait_idle(60)


def test_module_pages(page: Any, live: Live) -> None:
    _set_up(page, live)
    page.get_by_role("link", name="woob modules").click()
    page.get_by_text("paperwoob_fake").first.wait_for()
    for tab in ("Catalogue", "Repositories"):
        page.get_by_role("link", name=tab).first.click()
        page.wait_for_load_state()
    page.goto("/modules/paperwoob_fake")
    page.get_by_role("heading", name="paperwoob_fake").wait_for()


#: The first elements that stick out of the page on the right.
_WIDE_ELEMENTS = """() => {
  const width = document.documentElement.clientWidth + 1;
  return [...document.querySelectorAll("body *")]
    .filter(e => e.getBoundingClientRect().right > width)
    .slice(0, 5)
    .map(e => `${e.tagName}.${e.className} ${Math.round(e.getBoundingClientRect().right)}`);
}"""


def test_phone_layout_and_dark_theme(chromium: Any, live: Live) -> None:
    """EF-67: usable on a phone, follows the system theme."""
    context = chromium.new_context(
        base_url=live.url,
        viewport={"width": 390, "height": 844},
        color_scheme="dark",
        is_mobile=True,
        has_touch=True,
    )
    page = context.new_page()
    problems = _watch(page)
    _set_up(page, live)
    pages = ("/", "/accounts", "/accounts/new", "/history", "/runs", "/modules")
    for path in (*pages, "/settings", "/security", "/security/audit"):
        page.goto(path)
        overflow = page.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        wide = page.evaluate(_WIDE_ELEMENTS)
        assert overflow <= 0, f"{path} scrolls sideways ({overflow}px): {wide}"
    background = page.evaluate("getComputedStyle(document.body).backgroundColor")
    assert background != "rgb(242, 244, 241)"  # the light "paper" colour
    context.close()
    assert not problems, problems


@pytest.mark.skipif(
    not os.environ.get("PAPERWOOB_SCREENSHOTS"), reason="set PAPERWOOB_SCREENSHOTS to a directory"
)
def test_screenshots_for_the_readme(
    chromium: Any, live: Live, web_engine: Engine, web_settings: Settings, fake_login: str
) -> None:
    """Not a check: writes the README screenshots (light theme, 1280 by 800)."""
    target = Path(os.environ["PAPERWOOB_SCREENSHOTS"])
    target.mkdir(parents=True, exist_ok=True)
    context = chromium.new_context(
        base_url=live.url, viewport={"width": 1280, "height": 800}, color_scheme="light"
    )
    page = context.new_page()
    _set_up(page, live)
    with Session(web_engine) as db:
        service = AccountService(db, Vault(web_settings.secret_keys))
        phone = service.create(
            "Phone operator",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "subscriptions": "2"},
        )
        payroll = service.create(
            "Payroll",
            "paperwoob_fake",
            {"login": fake_login + "p", "password": f"pw-{fake_login}p", "scenario": "otp"},
        )
        db.commit()
        phone_id, payroll_id = phone.id, payroll.id
    live.runner.submit("Phone operator")
    assert live.runner.wait_idle(60)
    with Session(web_engine) as db:
        stored = db.get(Account, payroll_id)
        assert stored is not None
        stored.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
    shots = {
        "dashboard": "/",
        "account": f"/accounts/{phone_id}",
        "modules": "/modules",
    }
    for name, path in shots.items():
        page.goto(path)
        page.screenshot(path=str(target / f"{name}.png"))
    page.goto(f"/accounts/{payroll_id}")
    page.get_by_role("button", name="Log in").first.click()
    page.get_by_role("dialog").get_by_label("Code received by SMS").wait_for(timeout=30_000)
    page.screenshot(path=str(target / "login.png"))
    context.close()
