"""Interactive login (EF-51 to EF-54, Figma 6:97).

"Log in" queues an interactive run of the account (``accounts._start``) and
opens a window over the account page. While the run connects, the window
asks the server for news every two seconds (HTMX); when the website asks a
question, it shows the fields to fill or the "I have validated" button of an
app validation. Answers go to the waiting run in memory only
(``paperwoob.interactions``).
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from starlette.responses import Response

from paperwoob.accounts import AccountService
from paperwoob.db.models import Account, PendingInteraction, Run
from paperwoob.enums import AccountStatus, InteractionKind, RunStatus
from paperwoob.providers.base import ConfigField
from paperwoob.sync import batch
from paperwoob.web.context import Ctx, page_context, require_user
from paperwoob.web.routes.accounts import _account, _asked_secrets, _detail_page, _start

router = APIRouter(prefix="/accounts")
CtxDep = Annotated[Ctx, Depends(page_context)]


def _state(ctx: Ctx, account: Account, run_id: int) -> dict[str, Any]:
    pending = ctx.services.interactions.pending(ctx.db, account.id)
    run = ctx.db.get(Run, run_id) if run_id else None
    if run is not None and run.account_id != account.id:
        run = None
    if run is not None:
        running = run.status in batch.ACTIVE
    else:
        runner = ctx.services.runner
        running = runner is not None and runner.is_queued(account.name)
    # (index in the question, field): the answer form names fields by index.
    fields: list[tuple[int, ConfigField]] = []
    if pending is not None:
        for index, raw in enumerate(pending.fields):
            try:
                fields.append((index, ConfigField.model_validate(raw)))
            except ValueError:
                continue
    state = "question" if pending else "running" if running else "done"
    succeeded = (
        run.status in (RunStatus.SUCCEEDED, RunStatus.PARTIAL)
        if run is not None
        else account.status is AccountStatus.OK
    )
    return {
        "state": state,
        # Changes when the window must be redrawn (HTMX polling).
        "key": f"{state}-{pending.id if pending else 0}",
        "run": run.id if run is not None else 0,
        "succeeded": succeeded,
        "pending": pending,
        "app": pending is not None and pending.kind is InteractionKind.APP_VALIDATION,
        "fields": fields,
        "needs_secrets": bool(AccountService(ctx.db, ctx.vault).ask_fields(account)),
    }


@router.post("/{account_id}/login")
def start(ctx: CtxDep, account_id: int) -> Response:
    """EF-51: an interactive run of this account."""
    account = _account(ctx, account_id)
    asked = _asked_secrets(ctx, account)
    if asked is None:
        return ctx.redirect(f"/accounts/{account.id}/sync?login=1")
    return _start(ctx, account, dry_run=False, asked=asked, login=True)


@router.get("/{account_id}/login")
def window(ctx: CtxDep, account_id: int, run: int = 0) -> Response:
    account = _account(ctx, account_id)
    return _detail_page(ctx, account, login=_state(ctx, account, run))


@router.get("/{account_id}/login/panel")
def panel(ctx: CtxDep, account_id: int, run: int = 0, key: str = "") -> Response:
    """The window's content, polled while the run connects. Nothing is
    swapped while it stays the same (keeps the focus, HTMX ignores 204)."""
    account = _account(ctx, account_id)
    state = _state(ctx, account, run)
    if key and key == state["key"]:
        return Response(status_code=204)
    return ctx.render("accounts/_login_panel.html", account=account, login=state)


def _back(account: Account, run: str) -> str:
    target = f"/accounts/{account.id}/login"
    return f"{target}?run={run}" if run.isdigit() and len(run) < 12 else target


def _interaction(ctx: Ctx, account: Account, interaction_id: int) -> PendingInteraction | None:
    row = ctx.db.get(PendingInteraction, interaction_id)
    return row if row is not None and row.account_id == account.id else None


@router.post("/{account_id}/login/{interaction_id}")
def answer(ctx: CtxDep, account_id: int, interaction_id: int) -> Response:
    """EF-51: the answers go to the waiting run, never to the database."""
    account = _account(ctx, account_id)
    row = _interaction(ctx, account, interaction_id)
    if row is None:
        return ctx.redirect(_back(account, ctx.form.get("run")))
    values: dict[str, str] = {}
    for index, raw in enumerate(row.fields):
        key = raw.get("key") if isinstance(raw, dict) else None
        if isinstance(key, str):
            values[key] = ctx.form.get(f"answer-{index}")
    if ctx.services.interactions.answer(account.id, row.id, values):
        ctx.audit("account.login_answered", target=account.name)
        ctx.db.commit()
    return ctx.redirect(_back(account, ctx.form.get("run")))


@router.post("/{account_id}/login/{interaction_id}/cancel")
def cancel(ctx: CtxDep, account_id: int, interaction_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    row = _interaction(ctx, account, interaction_id)
    if row is not None:
        ctx.services.interactions.cancel(account.id, row.id)
    return ctx.redirect(_back(account, ctx.form.get("run")))
