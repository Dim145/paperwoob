"""Secret-leak test (spec 12.1, acceptance criterion 9).

One complete pass through the interface, the workers, the API and the
notifications with generated secrets, then a search for every one of them in
clear: files of ``/data`` (database, WAL, woob directories), log lines as
the service writes them, HTTP responses, notifications sent, and the
command line and environment of every worker. No occurrence is tolerated,
except the API token on the single page that shows it once (ES-04).
"""

from __future__ import annotations

import base64
import io
import logging
import re
import secrets
import subprocess  # nosec B404 - wrapped to record the workers' arguments
import sys
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from conftest import FAKE_MODULES
from fake_paperless import TOKEN as PAPERLESS_TOKEN
from fake_paperless import FakePaperless
from paperwoob import notifications
from paperwoob.accounts import AccountService
from paperwoob.config import Settings
from paperwoob.db.models import Account
from paperwoob.enums import AccountStatus
from paperwoob.logging_setup import RedactingFormatter
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault
from test_web_pages import _login_panel, installed, paperless, runner, ui, web_engine, web_settings
from web_helpers import ORIGIN, Browser

sys.path.insert(0, str(FAKE_MODULES))
from paperwoob_fake.module import expected_otp

__all__ = ["installed", "paperless", "runner", "ui", "web_engine", "web_settings"]


@pytest.fixture
def service_log() -> Iterator[io.StringIO]:
    """Log lines exactly as the service writes them (masking formatter)."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.setLevel(logging.DEBUG)
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield stream
    root.removeHandler(handler)
    root.setLevel(previous)


@pytest.fixture
def worker_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Command line and environment of every process started."""
    calls: list[dict[str, Any]] = []
    original = subprocess.Popen

    def recording(args: Any, *rest: Any, **kwargs: Any) -> Any:
        calls.append({"args": [str(a) for a in args], "env": dict(kwargs.get("env") or {})})
        return original(args, *rest, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", recording)
    return calls


class Responses:
    """Every response the browser and the API client received."""

    def __init__(self) -> None:
        self.bodies: list[str] = []
        self.allowed: dict[int, str] = {}
        #: Responses that show several secrets once on purpose.
        self.allowed_many: dict[int, set[str]] = {}

    def wrap(self, client: TestClient) -> None:
        original = client.request

        def request(*args: Any, **kwargs: Any) -> Any:
            response = original(*args, **kwargs)
            headers = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
            self.bodies.append(headers + "\n" + response.text)
            return response

        client.request = request  # type: ignore[method-assign]


def _occurrences(secret: str, text: str) -> int:
    # Digit codes: not inside a longer number nor after a dot (microseconds).
    if secret.isdigit():
        return len(re.findall(rf"(?<![0-9.]){re.escape(secret)}(?![0-9])", text))
    return text.count(secret)


def _create_and_sync(ui: Browser, runner: SyncRunner, login: str, password: str) -> int:
    """An account created through the form, tested then saved (EF-11), then
    synchronised into Paperless."""
    ui.get("/accounts/new?module=paperwoob_fake")
    form = {
        "module": "paperwoob_fake",
        "name": "Operator",
        "p-login": login,
        "mode-password": "stored",
        "doc_types": ["bill", "payslip"],
        "initial_import": "all",
    }
    tested = ui.post("/accounts/new", {**form, "p-password": password, "action": "test"})
    draft = re.search(r'name="draft" value="([^"]+)"', tested.text)
    assert draft is not None
    saved = ui.post("/accounts/new", {**form, "draft": draft[1], "action": "save"})
    assert saved.status_code == 303
    account_id = int(saved.headers["location"].split("/")[2].split("?")[0])
    ui.get(f"/accounts/{account_id}")
    ui.post(f"/accounts/{account_id}/sync")
    assert runner.wait_idle(60)
    return account_id


def _interactive_login(
    ui: Browser, engine: Engine, settings: Settings, runner: SyncRunner, login: str
) -> None:
    """A login with a verification code (EF-51)."""
    with Session(engine) as db:
        account = AccountService(db, Vault(settings.secret_keys)).create(
            "Payroll",
            "paperwoob_fake",
            {"login": login, "password": "pw-" + login, "scenario": "otp"},
        )
        account.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        account_id = account.id
    ui.get(f"/accounts/{account_id}")
    location = ui.post(f"/accounts/{account_id}/login").headers["location"]
    run_id = int(location.rsplit("=", 1)[1])
    panel = _login_panel(ui, account_id, "Message from the website", run_id)
    interaction = re.search(rf'action="/accounts/{account_id}/login/(\d+)"', panel)
    assert interaction is not None
    ui.get(location)
    ui.post(
        f"/accounts/{account_id}/login/{interaction[1]}",
        {"answer-0": expected_otp(login), "run": str(run_id)},
    )
    assert runner.wait_idle(60)


def _notify(
    ui: Browser, engine: Engine, settings: Settings, url: str, account_id: int
) -> list[str]:
    """A saved notification address, then an event sent (ES-42)."""
    ui.get("/settings")
    ui.post("/settings/notifications/urls", {"urls": url})
    sent: list[str] = []

    def sender(_urls: list[str], title: str, body: str, _warning: bool) -> bool:
        sent.append(f"{title}\n{body}")
        return True

    notifier = notifications.Notifier(settings, engine, Vault(settings.secret_keys), sender=sender)
    notifier.check_now()
    with Session(engine) as db:
        stored = db.get(Account, account_id)
        assert stored is not None
        stored.status = AccountStatus.ACTION_NEEDED
        stored.status_message = "Please accept the terms, Jane Doe (IBAN FR76 3000 6000)"
        db.commit()
    assert notifier.check_now()
    notifier.shutdown()
    assert sent and not any("Jane" in text or "IBAN" in text for text in sent)
    with Session(engine) as db:
        stored = db.get(Account, account_id)
        assert stored is not None
        stored.status = AccountStatus.OK
        db.commit()
    return sent


def _enable_totp(ui: Browser, responses: Responses) -> tuple[str, list[str]]:
    """TOTP enabled from the security page: its secret and recovery codes are
    shown once (on these pages only)."""
    first = len(responses.bodies)
    secret, codes = ui.enable_totp("/security/totp")
    for index in range(first, len(responses.bodies)):
        responses.allowed_many[index] = {secret, *codes}
    return secret, codes


def _use_api(ui: Browser, runner: SyncRunner, responses: Responses, account_id: int) -> str:
    """An API token created, used to synchronise, then to follow the run."""
    ui.get("/security")
    created = ui.post("/security/tokens", {"name": "n8n"})
    token = re.search(r'value="(pwb_[^"]+)"', created.text)
    assert token is not None
    responses.allowed[len(responses.bodies) - 1] = token[1]  # shown once (ES-04)
    with TestClient(ui.app, base_url=ORIGIN) as api:
        responses.wrap(api)
        headers = {"Authorization": f"Bearer {token[1]}"}
        started = api.post(f"/api/v1/accounts/{account_id}/sync", headers=headers)
        assert started.status_code == 202
        assert runner.wait_idle(60)
        api.get(f"/api/v1/runs/{started.json()['run_id']}", headers=headers)
    return token[1]


def _forms(secret: str) -> set[str]:
    """The secret as it could be written: as is, URL-encoded, in base64."""
    raw = secret.encode()
    return {
        secret,
        quote(secret, safe=""),
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
    }


def _search(
    secrets_by_name: dict[str, str], places: dict[str, str], responses: Responses
) -> list[str]:
    found = []
    for name, secret in secrets_by_name.items():
        for place, text in places.items():
            if place.startswith("response "):
                index = int(place.split()[1])
                if secret == responses.allowed.get(index) or secret in responses.allowed_many.get(
                    index, set()
                ):
                    continue  # shown once, on purpose
            hits = _occurrences(secret, text) + sum(
                text.count(form) for form in _forms(secret) - {secret}
            )
            if hits:
                found.append(f"{name} in {place} ({hits})")
    return found


def test_no_secret_is_found_anywhere(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    service_log: io.StringIO,
    worker_calls: list[dict[str, Any]],
    base_env: dict[str, str],
) -> None:
    responses = Responses()
    responses.wrap(ui.client)
    login_a, login_b = "leak" + secrets.token_hex(4), "leak" + secrets.token_hex(4)
    gotify_token = "Gt" + secrets.token_hex(10)

    account_a = _create_and_sync(ui, runner, login_a, "pw-" + login_a)
    _interactive_login(ui, web_engine, web_settings, runner, login_b)
    sent = _notify(
        ui,
        web_engine,
        web_settings,
        f"gotifys://gotify.example.org/{gotify_token}",
        account_a,
    )
    token = _use_api(ui, runner, responses, account_a)
    totp_secret, recovery_codes = _enable_totp(ui, responses)
    session_cookie = next(c.value for c in ui.client.cookies.jar if "session" in c.name)
    time.sleep(0.2)  # last log lines of the run threads

    clear_secrets = {
        "account password": "pw-" + login_a,
        "second account password": "pw-" + login_b,
        "verification code": expected_otp(login_b),
        "notification token": gotify_token,
        "API token": token,
        "Paperless token": PAPERLESS_TOKEN,
        "administrator password": ui.password,  # type: ignore[attr-defined]
        "master key": base_env["PAPERWOOB_SECRET_KEY"],
        "TOTP secret": totp_secret,
        **{f"recovery code {i}": code for i, code in enumerate(recovery_codes)},
    }
    data_files = {
        str(path): path.read_bytes().decode("latin-1")
        for path in web_settings.data_dir.rglob("*")
        if path.is_file()
    }
    assert any(name.endswith("paperwoob.db") for name in data_files)
    workers = [c for c in worker_calls if "paperwoob.worker" in " ".join(c["args"])]
    assert workers, "no worker was started"
    # Workers get an explicit, minimal environment (never the inherited one).
    assert all(c["env"] for c in workers)
    places: dict[str, str] = {
        **{f"file {name}": content for name, content in data_files.items()},
        "service log": service_log.getvalue(),
        "notifications": "\n".join(sent),
        **{
            f"worker {i}": " ".join(call["args"]) + "\n" + repr(call["env"])
            for i, call in enumerate(worker_calls)
        },
        **{f"response {i}": body for i, body in enumerate(responses.bodies)},
    }
    # The search itself works, and it looked at real material.
    assert _search({"x": "pw-" + login_a}, {"planted": f"a=pw-{login_a}"}, responses)
    assert len(responses.bodies) > 15 and "run #" in service_log.getvalue()
    found = _search(clear_secrets, places, responses)
    # The session cookie only travels in HTTP headers: never stored nor logged.
    stored = {name: text for name, text in places.items() if not name.startswith("response ")}
    found += _search({"session cookie": session_cookie}, stored, responses)
    # Logins are not secrets for the interface, but are stored encrypted.
    for login in (login_a, login_b):
        found += [f"login in {f}" for f, content in data_files.items() if login in content]
    assert not found, found
