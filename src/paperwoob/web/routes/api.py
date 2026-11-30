"""Token API (EF-80 to EF-82, ES-04, ES-23, ES-30).

``Authorization: Bearer pwb_...`` with a token of scope ``sync``. No cookie
is read, so no CSRF token either (``CSRF_EXEMPT_PREFIXES``). Every refusal
of a token looks the same (401), and repeated refusals from one address are
blocked progressively; each token also has a budget of synchronisations and
reads per minute. Starting a synchronisation is audited with the token's
prefix; reading runs once per token and per hour (a polling client would
otherwise fill the audit trail), and every read updates the token's last use.

Run states carry no personal data: ids, statuses, dates and counters.
"""

from __future__ import annotations

import math
from collections.abc import Iterator
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.responses import Response

from paperwoob import api_tokens, audit, settings_store
from paperwoob.accounts import AccountService
from paperwoob.db.models import Account, ApiToken, Run, Setting
from paperwoob.enums import AccountStatus, ApiTokenScope, RunTrigger
from paperwoob.paperless.target import env_locked
from paperwoob.scheduler import scheduled
from paperwoob.sync import batch
from paperwoob.sync.engine import PAPERLESS_ALERT
from paperwoob.web.context import Services, services
from paperwoob.web.security import client_ip

router = APIRouter(prefix="/api/v1")

ACTOR = "api"


def _json(code: int, headers: dict[str, str] | None = None, **body: Any) -> JSONResponse:
    return JSONResponse(body, status_code=code, headers=headers)


def _too_many(wait: float) -> JSONResponse:
    return _json(429, {"Retry-After": str(max(1, math.ceil(wait)))}, error="rate_limited")


def _db(request: Request) -> Iterator[Session]:
    with Session(services(request).engine, expire_on_commit=False) as session:
        yield session


DbDep = Annotated[Session, Depends(_db)]


def _authenticate(request: Request, db: Session, *, sync: bool) -> ApiToken | JSONResponse:
    svc = services(request)
    if request.headers.get("sec-fetch-site", "none") not in ("none", "same-origin"):
        # A web page making the browser call the API (no-cors requests need no
        # preflight): never a legitimate client, and it must not lock them out.
        return _json(403, error="forbidden")
    ip = client_ip(request) or "unknown"
    keys = (("api", ip),)
    wait = svc.limiter.retry_after(*keys)
    if wait > 0:
        return _too_many(wait)
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    token = value.strip() if scheme.lower() == "bearer" else ""
    row = api_tokens.verify(db, token[:200], ApiTokenScope.SYNC) if token else None
    if row is None:
        if token:
            # Only a presented token is a guess (ES-23, ES-30); requests
            # without one cannot lock out the clients sharing the address.
            svc.limiter.failure(*keys)
            audit.record(db, "api.auth_failed", actor=ACTOR, ip=ip)
            db.commit()
        return _json(401, {"WWW-Authenticate": "Bearer"}, error="unauthorized")
    budget = svc.api_sync_budget if sync else svc.api_read_budget
    wait = budget.hit(row.prefix)
    if wait > 0:
        db.rollback()
        return _too_many(wait)
    db.commit()
    return row


def _paperless_refusal(svc: Services, db: Session) -> JSONResponse | None:
    url = svc.settings.paperless_url or settings_store.get(db, settings_store.PAPERLESS_URL)
    stored = db.get(Setting, settings_store.PAPERLESS_TOKEN)
    token = env_locked(svc.settings)["token"] or (
        stored is not None and stored.value_enc is not None
    )
    if not url or not token:
        return _json(503, error="paperless_not_configured")
    alert = settings_store.get_alert(db, PAPERLESS_ALERT)
    if alert and alert.get("kind") == "paperless_auth":
        return _json(503, error="paperless_suspended")
    return None


def _account_refusal(svc: Services, db: Session, account: Account) -> JSONResponse | None:
    if not account.enabled or account.status is AccountStatus.DISABLED:
        return _json(409, error="account_disabled")
    if AccountService(db, svc.vault).ask_fields(account):
        return _json(409, error="secrets_required")
    if svc.runner is not None and svc.runner.is_queued(account.name):
        return _json(409, error="already_running")
    return None


def _when(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _counters(run: Run) -> dict[str, int]:
    return {
        str(k): v
        for k, v in (run.counters or {}).items()
        if isinstance(v, int) and not isinstance(v, bool)
    }


def run_state(db: Session, run: Run) -> dict[str, Any]:
    """EF-82: the state of a run, without personal data."""
    state: dict[str, Any] = {
        "id": run.id,
        "account_id": run.account_id,
        "parent_id": run.parent_id,
        "trigger": run.trigger.value,
        "mode": run.mode.value,
        "status": run.status.value,
        "created_at": _when(run.created_at),
        "started_at": _when(run.started_at),
        "finished_at": _when(run.finished_at),
        "counters": _counters(run),
    }
    if run.account_id is None:
        children = db.scalars(select(Run).where(Run.parent_id == run.id).order_by(Run.id))
        state["runs"] = [
            {"id": c.id, "account_id": c.account_id, "status": c.status.value} for c in children
        ]
    return state


@router.post("/accounts/{account_id}/sync")
def sync_account(request: Request, db: DbDep, account_id: int) -> Response:
    """EF-81: synchronise one account; answers at once with the run id."""
    auth = _authenticate(request, db, sync=True)
    if isinstance(auth, JSONResponse):
        return auth
    svc = services(request)
    account = db.get(Account, account_id)
    if account is None:
        return _json(404, error="not_found")
    refusal = _paperless_refusal(svc, db) or _account_refusal(svc, db, account)
    runner = svc.runner
    if refusal is not None or runner is None:
        return refusal or _json(503, error="unavailable")
    run = batch.queue_run(db, account, RunTrigger.API)
    audit.record(
        db,
        "api.sync",
        actor=ACTOR,
        target=account.name,
        ip=client_ip(request),
        details={"token": auth.prefix, "run": run.id},
    )
    db.commit()
    if runner.submit(account.name, trigger=RunTrigger.API, run_id=run.id) is None:
        batch.cancel_queued(db, run.id, "already queued or running")
        return _json(409, error="already_running")
    return _json(202, run_id=run.id, status=run.status.value)


@router.post("/sync")
def sync_all(request: Request, db: DbDep) -> Response:
    """EF-81: every account that scheduled runs would start (enabled, not
    waiting for a human, no secret typed at each connection)."""
    auth = _authenticate(request, db, sync=True)
    if isinstance(auth, JSONResponse):
        return auth
    svc = services(request)
    refusal = _paperless_refusal(svc, db)
    if refusal is not None:
        return refusal
    runner = svc.runner
    if runner is None:
        return _json(503, error="unavailable")
    parent = batch.global_run(db, RunTrigger.API)
    children = [
        (account.name, batch.queue_run(db, account, RunTrigger.API, parent))
        for account in db.scalars(select(Account).order_by(Account.id))
        if scheduled(account) and not runner.is_queued(account.name)
    ]
    audit.record(
        db,
        "api.sync",
        actor=ACTOR,
        target="*",
        ip=client_ip(request),
        details={"token": auth.prefix, "run": parent.id, "accounts": len(children)},
    )
    db.commit()
    parent_id = parent.id
    if not children:
        batch.finish_parent(db, parent_id)
    for name, child in children:
        if runner.submit(name, trigger=RunTrigger.API, run_id=child.id) is None:
            batch.cancel_queued(db, child.id, "already queued or running")
    db.expire_all()
    parent_row = db.get(Run, parent_id)
    status = parent_row.status.value if parent_row is not None else "running"
    return _json(202, run_id=parent_id, status=status, accounts=len(children))


@router.get("/runs/{run_id}")
def get_run(request: Request, db: DbDep, run_id: int) -> Response:
    """EF-82."""
    auth = _authenticate(request, db, sync=False)
    if isinstance(auth, JSONResponse):
        return auth
    if services(request).api_use_audit.hit(auth.prefix) == 0:
        audit.record(db, "api.token_used", actor=ACTOR, target=auth.prefix, ip=client_ip(request))
        db.commit()
    run = db.get(Run, run_id)
    if run is None:
        return _json(404, error="not_found")
    return _json(200, **run_state(db, run))
