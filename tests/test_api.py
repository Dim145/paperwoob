"""J5 step 4: API tokens and the token API (EF-80 to EF-82, ES-04, ES-23, ES-30)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from fake_paperless import FakePaperless
from paperwoob import api_tokens
from paperwoob.accounts import AccountService
from paperwoob.auth.ratelimit import WindowLimiter
from paperwoob.config import Settings
from paperwoob.db.models import Account, ApiToken, AuditLog, Run, WebSession
from paperwoob.enums import AccountStatus, RunMode, RunStatus, RunTrigger
from paperwoob.sync import batch
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault
from test_web_pages import installed, paperless, runner, ui, web_engine, web_settings
from web_helpers import ORIGIN, Browser

__all__ = ["installed", "paperless", "runner", "ui", "web_engine", "web_settings"]


def _account(engine: Engine, settings: Settings, name: str, login: str, **extra: str) -> int:
    with Session(engine) as db:
        account = AccountService(db, Vault(settings.secret_keys)).create(
            name, "paperwoob_fake", {"login": login, "password": "pw-" + login, **extra}
        )
        db.commit()
        return account.id


@pytest.fixture
def token(web_engine: Engine) -> str:
    with Session(web_engine) as db:
        _, value = api_tokens.create(db, "n8n", actor="test")
        db.commit()
    return value


@pytest.fixture
def api(ui: Browser) -> Iterator[TestClient]:
    """A client without cookies, as an external tool."""
    with TestClient(ui.app, base_url=ORIGIN) as client:
        yield client


def _auth(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


# ---------------------------------------------------------- tokens


def test_tokens_are_random_hashed_and_revocable(web_engine: Engine) -> None:
    with Session(web_engine) as db:
        row, value = api_tokens.create(db, "  n8n   workflow ", actor="test")
        db.commit()
        assert re.fullmatch(r"pwb_[0-9a-f]{8}_[A-Za-z0-9_-]{43}", value)
        assert value.startswith(row.prefix + "_") and row.name == "n8n workflow"
        assert value not in (row.token_hash, row.prefix) and len(row.token_hash) == 64
        assert api_tokens.verify(db, value, row.scope) is row
        assert row.last_used_at is not None
        for wrong in ("", "pwb_", value[:-1] + ("A" if value[-1] != "A" else "B"), value + "x"):
            assert api_tokens.verify(db, wrong, row.scope) is None
        unknown = "pwb_00000000_" + "A" * 43
        assert api_tokens.verify(db, unknown, row.scope) is None
        assert api_tokens.revoke(db, row.id, actor="test")
        assert not api_tokens.revoke(db, row.id, actor="test")
        assert api_tokens.verify(db, value, row.scope) is None
        events = list(db.scalars(select(AuditLog.event).where(AuditLog.event.like("api.%"))))
        assert events == ["api.token_created", "api.token_revoked"]
        with pytest.raises(api_tokens.TokenError):
            api_tokens.create(db, "   ", actor="test")


def test_tokens_on_the_security_page(ui: Browser, web_engine: Engine) -> None:
    ui.get("/security")
    created = ui.post("/security/tokens", {"name": "n8n"})
    assert created.status_code == 200
    value = re.search(r'value="(pwb_[^"]+)"', created.text)
    assert value is not None
    page = ui.get("/security").text
    assert value[1] not in page and value[1][:12] in page  # prefix only
    with Session(web_engine) as db:
        row = db.scalar(select(ApiToken))
        assert row is not None and row.name == "n8n"
        token_id = row.id
        # ES-24: revoking (like creating) needs a recent re-authentication.
        for session in db.scalars(select(WebSession)):
            session.reauth_at = None
        db.commit()
    ui.get("/security")
    assert ui.post(f"/security/tokens/{token_id}/revoke").headers["location"].startswith("/reauth")
    ui.get("/security")
    assert ui.post("/security/tokens", {"name": "x"}).headers["location"].startswith("/reauth")


# ---------------------------------------------------------- authentication


def test_api_refuses_missing_or_wrong_tokens(
    api: TestClient, ui: Browser, web_engine: Engine, token: str
) -> None:
    for headers in (
        {},
        {"Authorization": "Basic abc"},
        _auth("pwb_00000000_" + "A" * 43),
        _auth(token + "x"),
    ):
        response = api.post("/api/v1/sync", headers=headers)
        assert response.status_code == 401
        assert response.json() == {"error": "unauthorized"}
        assert response.headers["www-authenticate"] == "Bearer"
    # A browser session is not an API credential (and needs no CSRF token here).
    assert ui.client.post("/api/v1/sync").status_code == 401
    # Requests without a token are not guesses: they never lock anyone out.
    for _ in range(10):
        api.post("/api/v1/sync")
    assert api.post("/api/v1/sync", headers=_auth(token)).status_code != 429
    # A web page making the browser call the API is refused outright.
    cross = api.post("/api/v1/sync", headers={**_auth(token), "Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    with Session(web_engine) as db:
        refused = db.scalars(select(AuditLog).where(AuditLog.event == "api.auth_failed")).all()
        assert len(refused) == 2  # the two presented tokens only
    # ES-23: repeated refusals from one address are blocked progressively.
    for _ in range(5):
        api.post("/api/v1/sync", headers=_auth("nope"))
    blocked = api.post("/api/v1/sync", headers=_auth(token))
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) >= 1
    assert api.get("/api/v1/unknown").json() == {"error": "not_found"}


# ---------------------------------------------------------- synchronisations


def test_sync_one_account_then_follow_it(
    api: TestClient,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    token: str,
    fake_login: str,
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    started = api.post(f"/api/v1/accounts/{account_id}/sync", headers=_auth(token))
    assert started.status_code == 202
    body = started.json()
    assert body["status"] == "queued" and isinstance(body["run_id"], int)
    assert runner.wait_idle(60)
    state = api.get(f"/api/v1/runs/{body['run_id']}", headers=_auth(token)).json()
    assert state["status"] == "succeeded" and state["trigger"] == "api"
    assert state["account_id"] == account_id and state["counters"]["imported"] > 0
    assert "log" not in state and "Operator" not in str(state)  # no personal data
    for _ in range(3):  # ES-30: reads audited once per token and per hour
        api.get(f"/api/v1/runs/{body['run_id']}", headers=_auth(token))
    with Session(web_engine) as db:
        runs = list(db.scalars(select(Run).where(Run.account_id == account_id)))
        assert [r.id for r in runs] == [body["run_id"]]  # the queued run was used
        audit = db.scalar(select(AuditLog).where(AuditLog.event == "api.sync"))
        assert audit is not None and audit.details is not None
        assert audit.details["token"] == token[:12]
        assert token not in str(audit.details)
        used = db.scalars(select(AuditLog).where(AuditLog.event == "api.token_used")).all()
        assert [u.target for u in used] == [token[:12]]

    assert api.post("/api/v1/accounts/999/sync", headers=_auth(token)).status_code == 404
    assert api.get("/api/v1/runs/999", headers=_auth(token)).status_code == 404
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None
        account.enabled = False
        db.commit()
    refused = api.post(f"/api/v1/accounts/{account_id}/sync", headers=_auth(token))
    assert refused.status_code == 409 and refused.json() == {"error": "account_disabled"}


def test_global_sync(
    api: TestClient,
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    token: str,
    fake_login: str,
) -> None:
    first = _account(web_engine, web_settings, "First", fake_login)
    second = _account(web_engine, web_settings, "Second", fake_login + "b")
    waiting = _account(web_engine, web_settings, "Waiting", fake_login + "c")
    with Session(web_engine) as db:
        account = db.get(Account, waiting)
        assert account is not None
        account.status = AccountStatus.LOGIN_REQUIRED  # waits for a human: left out
        db.commit()
    started = api.post("/api/v1/sync", headers=_auth(token))
    assert started.status_code == 202 and started.json()["accounts"] == 2
    parent_id = started.json()["run_id"]
    assert runner.wait_idle(60)
    state = api.get(f"/api/v1/runs/{parent_id}", headers=_auth(token)).json()
    assert state["account_id"] is None and state["status"] == "succeeded"
    assert {r["account_id"] for r in state["runs"]} == {first, second}
    assert state["counters"]["accounts"] == 2 and state["counters"]["failed_accounts"] == 0
    assert "All the accounts" in ui.get("/runs").text

    # ES-23: each token has a budget of synchronisations per minute.
    ui.services.api_sync_budget = WindowLimiter(1, 60)
    assert api.post("/api/v1/sync", headers=_auth(token)).status_code == 202
    assert runner.wait_idle(60)
    assert api.post("/api/v1/sync", headers=_auth(token)).status_code == 429


# ---------------------------------------------------------- queued and global runs


def test_global_runs_add_up_their_children(web_engine: Engine, web_settings: Settings) -> None:
    ids = [_account(web_engine, web_settings, f"A{i}", f"login{i}") for i in range(3)]
    with Session(web_engine) as db:
        parent = batch.global_run(db, RunTrigger.API)
        children = [
            batch.queue_run(db, db.get(Account, i), RunTrigger.API, parent)  # type: ignore[arg-type]
            for i in ids
        ]
        db.commit()
        children[0].status = RunStatus.SUCCEEDED
        children[0].counters = {"imported": 2, "failed": 0}
        children[1].status = RunStatus.FAILED
        children[1].counters = {"imported": 0, "failed": 1}
        db.commit()
        batch.finish_parent(db, parent.id)
        assert parent.status is RunStatus.RUNNING  # one child still queued
        batch.cancel_queued(db, children[2].id, "busy")
        db.refresh(parent)
        assert parent.status is RunStatus.PARTIAL and parent.finished_at is not None
        assert parent.counters == {
            "imported": 2,
            "failed": 1,
            "accounts": 3,
            "failed_accounts": 1,
            "cancelled_accounts": 1,
        }
        assert children[2].log == "not started: busy"


def test_runs_left_by_a_previous_process_are_closed(
    web_engine: Engine, web_settings: Settings
) -> None:
    account_id = _account(web_engine, web_settings, "Left", "left1")
    locked_id = _account(web_engine, web_settings, "Locked", "left2")
    long_ago = datetime.now(UTC) - timedelta(days=1)
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        locked = db.get(Account, locked_id)
        assert account is not None and locked is not None
        locked.status = AccountStatus.SYNCING
        parent = batch.global_run(db, RunTrigger.API)
        queued = batch.queue_run(db, account, RunTrigger.API, parent)

        def run(account_id: int, started: datetime, **extra: object) -> Run:
            row = Run(
                account_id=account_id,
                trigger=RunTrigger.MANUAL,
                mode=RunMode.NORMAL,
                status=RunStatus.RUNNING,
                started_at=started,
                **extra,
            )
            db.add(row)
            return row

        stale = run(account_id, long_ago)
        recent = run(account_id, datetime.now(UTC))  # maybe a command-line run
        server = run(
            locked_id,
            datetime.now(UTC),
            by_server=True,
            previous_status=AccountStatus.LOGIN_REQUIRED.value,
        )
        server.status = RunStatus.WAITING_INTERACTION
        db.commit()
        ids = parent.id, queued.id, stale.id, recent.id, server.id
    assert batch.abandon_unfinished(web_engine, datetime.now(UTC) - timedelta(hours=1)) == 3
    with Session(web_engine) as db:
        statuses = [db.get(Run, i).status for i in ids]  # type: ignore[union-attr]
        assert statuses == [
            RunStatus.FAILED,  # its only child never started
            RunStatus.CANCELLED,
            RunStatus.FAILED,
            RunStatus.RUNNING,
            RunStatus.FAILED,  # the previous server's, however recent
        ]
        locked = db.get(Account, locked_id)
        assert locked is not None and locked.status is AccountStatus.LOGIN_REQUIRED


def test_a_deleted_account_does_not_keep_its_global_run_open(
    web_engine: Engine, web_settings: Settings
) -> None:
    ids = [_account(web_engine, web_settings, f"D{i}", f"del{i}") for i in range(2)]
    with Session(web_engine) as db:
        parent = batch.global_run(db, RunTrigger.API)
        first, second = (
            batch.queue_run(db, db.get(Account, i), RunTrigger.API, parent)  # type: ignore[arg-type]
            for i in ids
        )
        db.commit()
        first.status = RunStatus.SUCCEEDED
        db.commit()
        parent_id, second_id = parent.id, second.id
        db.delete(db.get(Account, ids[1]))  # its queued run goes with it
        db.commit()
    batch.after_run(web_engine, second_id)
    with Session(web_engine) as db:
        closed = db.get(Run, parent_id)
        assert closed is not None and closed.status is RunStatus.SUCCEEDED
