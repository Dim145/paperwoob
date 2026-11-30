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
from paperwoob.db.models import Account, PendingInteraction
from paperwoob.enums import InteractionKind
from paperwoob.providers.base import ConfigField
from paperwoob.web.context import Ctx, page_context, require_user
from paperwoob.web.routes.accounts import _account, _asked_secrets, _detail_page, _start

router = APIRouter(prefix="/accounts")
CtxDep = Annotated[Ctx, Depends(page_context)]


def _state(ctx: Ctx, account: Account) -> dict[str, Any]:
    pending = ctx.services.interactions.pending(ctx.db, account.id)
    runner = ctx.services.runner
    running = runner is not None and runner.is_queued(account.name)
    fields: list[ConfigField] = []
    if pending is not None:
        for raw in pending.fields:
            try:
                fields.append(ConfigField.model_validate(raw))
            except ValueError:
                continue
    return {
        "state": "question" if pending else "running" if running else "done",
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
def window(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    return _detail_page(ctx, account, login=_state(ctx, account))


@router.get("/{account_id}/login/panel")
def panel(ctx: CtxDep, account_id: int) -> Response:
    """The window's content, polled while the run connects."""
    account = _account(ctx, account_id)
    return ctx.render("accounts/_login_panel.html", account=account, login=_state(ctx, account))


def _interaction(ctx: Ctx, account: Account, interaction_id: int) -> PendingInteraction | None:
    row = ctx.db.get(PendingInteraction, interaction_id)
    return row if row is not None and row.account_id == account.id else None


@router.post("/{account_id}/login/{interaction_id}")
def answer(ctx: CtxDep, account_id: int, interaction_id: int) -> Response:
    """EF-51: the answers go to the waiting run, never to the database."""
    account = _account(ctx, account_id)
    row = _interaction(ctx, account, interaction_id)
    back = f"/accounts/{account.id}/login"
    if row is None:
        return ctx.redirect(back)
    values: dict[str, str] = {}
    for index, raw in enumerate(row.fields):
        key = raw.get("key") if isinstance(raw, dict) else None
        if isinstance(key, str):
            values[key] = ctx.form.get(f"answer-{index}")
    if ctx.services.interactions.answer(account.id, row.id, values):
        ctx.audit("account.login_answered", target=account.name)
        ctx.db.commit()
    return ctx.redirect(back)


@router.post("/{account_id}/login/{interaction_id}/cancel")
def cancel(ctx: CtxDep, account_id: int, interaction_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    row = _interaction(ctx, account, interaction_id)
    if row is not None:
        ctx.services.interactions.cancel(account.id, row.id)
    return ctx.redirect(f"/accounts/{account.id}/login")
