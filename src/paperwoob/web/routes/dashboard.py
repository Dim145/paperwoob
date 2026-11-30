"""Dashboard (EF-60): accounts at a glance, the action to take, latest
documents and the service status."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from starlette.responses import Response

from paperwoob import settings_store
from paperwoob.accounts import AccountService
from paperwoob.db.models import Account, Document, Module, Run
from paperwoob.enums import AccountStatus, DocumentStatus, ModuleStatus, RunMode
from paperwoob.hardening import is_linux
from paperwoob.messages import N_
from paperwoob.modules.catalogue import KEYRING_ALERT
from paperwoob.modules.integrity import TAMPERED_ALERT
from paperwoob.sandbox.landlock import abi_version
from paperwoob.scheduler import global_schedule
from paperwoob.sync.engine import PAPERLESS_ALERT
from paperwoob.web import paperless_ui, workers
from paperwoob.web.context import SETUP_DONE_SETTING, Ctx, page_context, require_user
from paperwoob.web.layout import ATTENTION, paperless_state
from paperwoob.web.routes.accounts import _summaries

router = APIRouter()
CtxDep = Annotated[Ctx, Depends(page_context)]

MESSAGES = {
    "sync_all_started": N_("Synchronisation of every enabled account started."),
    "sync_all_none": N_(
        "No account can be synchronised automatically: they are disabled, already running "
        "or ask for a secret at each connection."
    ),
    "no_paperless": N_("Configure Paperless in the settings first."),
}

#: Most urgent first, for the "delivery notice" banner.
_PRIORITY = [
    AccountStatus.MODULE_TAMPERED,
    AccountStatus.INVALID_CREDENTIALS,
    AccountStatus.LOGIN_REQUIRED,
    AccountStatus.ACTION_NEEDED,
    AccountStatus.CONFIG_REVIEW,
    AccountStatus.MODULE_ERROR,
]

#: What the user should do, per status (message ids).
NOTICE_TEXT = {
    AccountStatus.LOGIN_REQUIRED: (
        N_("{name} is waiting for a verification code"),
        N_(
            "The last collection stopped: the website asks for a verification. Open the account "
            "and use Log in to answer it; the next collections then reuse the session."
        ),
    ),
    AccountStatus.ACTION_NEEDED: (
        N_("{name} needs an action on its website"),
        N_(
            "Log in to the website yourself (new terms, password to renew...), then "
            "synchronise again."
        ),
    ),
    AccountStatus.INVALID_CREDENTIALS: (
        N_("The credentials of {name} are refused"),
        N_("Scheduled collections are suspended until the credentials are corrected."),
    ),
    AccountStatus.CONFIG_REVIEW: (
        N_("The settings of {name} must be reviewed"),
        N_("An update of its module changed the parameters it needs."),
    ),
    AccountStatus.MODULE_ERROR: (
        N_("The module of {name} fails"),
        N_("The website probably changed. A module update usually fixes it."),
    ),
    AccountStatus.MODULE_TAMPERED: (
        N_("The module of {name} was altered"),
        N_("Its files no longer match the verified version: it will not run until reinstalled."),
    ),
}


@dataclass(frozen=True, slots=True)
class Notice:
    title: str
    text: str
    href: str
    action: str
    when: datetime | None


def _notice(ctx: Ctx, accounts: list[Account]) -> Notice | None:
    _ = ctx.t.gettext
    alert = settings_store.get_alert(ctx.db, PAPERLESS_ALERT)
    if alert:
        return Notice(
            _("Paperless cannot be reached"),
            str(alert.get("message") or ""),
            "/settings#paperless",
            _("Check the connection"),
            None,
        )
    # WM-26 and WM-10: altered modules, refused keyring.
    if settings_store.get_alert(ctx.db, TAMPERED_ALERT):
        return Notice(
            _("A woob module was altered"),
            _("Its files no longer match the signed version: no synchronisation uses it."),
            "/modules",
            _("Repair the modules"),
            None,
        )
    keyring = settings_store.get_alert(ctx.db, KEYRING_ALERT)
    if keyring:
        return Notice(
            _("A woob repository presented another keyring"),
            _(
                "Its index and modules are refused: {repository}",
                repository=keyring.get("kind", ""),
            ),
            "/modules?tab=repositories",
            _("See the repositories"),
            None,
        )
    for status in _PRIORITY:
        for account in accounts:
            if account.status is status:
                title, text = NOTICE_TEXT[status]
                return Notice(
                    _(title, name=account.name),
                    _(text),
                    f"/accounts/{account.id}",
                    _("Open {name}", name=account.name),
                    account.last_run_at,
                )
    return None


def _summary(ctx: Ctx, accounts: list[Account]) -> str:
    t = ctx.t
    total = len(accounts)
    if total == 0:
        return t.gettext("No account yet. Add one to start collecting your documents.")
    ok = sum(1 for a in accounts if a.status is AccountStatus.OK)
    if ok == total:
        text = t.ngettext(
            "Your account is up to date.", "All your {count} accounts are up to date.", total
        )
    else:
        text = t.ngettext(
            "{count} account of {total} is up to date.",
            "{count} accounts of {total} are up to date.",
            ok,
            total=total,
        )
    attention = [a for a in accounts if a.status in ATTENTION]
    if attention:
        text += " " + t.ngettext(
            "{count} needs your attention.", "{count} need your attention.", len(attention)
        )
    return text


@router.get("/")
def dashboard(ctx: CtxDep) -> Response:
    require_user(ctx)
    accounts = AccountService(ctx.db, ctx.vault).all()
    since = datetime.now(UTC) - timedelta(days=30)
    imported = (DocumentStatus.IMPORTED, DocumentStatus.IMPORTED_DUPLICATE)
    total = int(
        ctx.db.scalar(
            select(func.count()).select_from(Document).where(Document.status.in_(imported))
        )
        or 0
    )
    recent_count = int(
        ctx.db.scalar(
            select(func.count())
            .select_from(Document)
            .where(Document.status == DocumentStatus.IMPORTED, Document.imported_at >= since)
        )
        or 0
    )
    latest = list(
        ctx.db.scalars(
            select(Document)
            .where(Document.status == DocumentStatus.IMPORTED)
            .order_by(Document.imported_at.desc(), Document.id.desc())
            .limit(5)
        )
    )
    names = {a.id: a.name for a in accounts}
    last_run = ctx.db.scalar(
        select(Run).where(Run.mode == RunMode.NORMAL).order_by(Run.id.desc()).limit(1)
    )
    abi = abi_version() if is_linux() else 0
    return ctx.render(
        "dashboard.html",
        accounts=accounts,
        summaries=_summaries(ctx, accounts),
        summary=_summary(ctx, accounts),
        notice=_notice(ctx, accounts),
        latest=latest,
        names=names,
        total_imported=total,
        recent_imported=recent_count,
        paperless=paperless_state(ctx),
        paperless_base=paperless_ui.public_base(ctx),
        doc_link=paperless_ui.document_link,
        modules=workers.installed_modules(ctx.settings),
        module_updates=int(
            ctx.db.scalar(
                select(func.count())
                .select_from(Module)
                .where(Module.status == ModuleStatus.UPDATE_AVAILABLE)
            )
            or 0
        ),
        schedule=global_schedule(ctx.db, ctx.settings),
        landlock_abi=abi,
        last_run=last_run,
        setup_unfinished=settings_store.get(ctx.db, SETUP_DONE_SETTING) != "1",
        messages=MESSAGES,
    )
