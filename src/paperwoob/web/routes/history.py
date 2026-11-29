"""History (EF-62) and run logs (EF-63)."""

from __future__ import annotations

from datetime import date, datetime, time
from typing import Annotated, Any, Final
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import Select, func, select
from starlette.responses import Response

from paperwoob.classification import WOOB_DOCUMENT_TYPES
from paperwoob.db.models import Account, Document, Run, Subscription
from paperwoob.enums import DocumentStatus
from paperwoob.messages import N_
from paperwoob.web import paperless_ui
from paperwoob.web.context import Ctx, page_context, require_user

router = APIRouter()
CtxDep = Annotated[Ctx, Depends(page_context)]

PAGE_SIZE: Final = 50
RETRYABLE: Final = frozenset({DocumentStatus.FAILED_PERMANENT, DocumentStatus.FAILED_TRANSIENT})
IGNORABLE: Final = frozenset(
    {
        DocumentStatus.FAILED_PERMANENT,
        DocumentStatus.FAILED_TRANSIENT,
        DocumentStatus.DISCOVERED,
        DocumentStatus.UNAVAILABLE,
    }
)
MESSAGES: Final = {
    "retried": N_("The document will be retried at the next synchronisation."),
    "ignored": N_("The document will be ignored."),
}


def _date(value: str) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def _filtered(  # noqa: PLR0917 - one parameter per filter
    ctx: Ctx, account: str, status: str, doc_type: str, start: str, end: str
) -> tuple[Select[Any], dict[str, str]]:
    query = select(Document)
    active: dict[str, str] = {}
    if account.isdigit():
        query = query.where(Document.account_id == int(account))
        active["account"] = account
    if status in {s.value for s in DocumentStatus}:
        query = query.where(Document.status == DocumentStatus(status))
        active["status"] = status
    if doc_type in WOOB_DOCUMENT_TYPES:
        query = query.where(Document.doc_type == doc_type)
        active["type"] = doc_type
    zone = ZoneInfo(ctx.settings.timezone)
    if (first := _date(start)) is not None:
        query = query.where(Document.discovered_at >= datetime.combine(first, time.min, zone))
        active["from"] = first.isoformat()
    if (last := _date(end)) is not None:
        query = query.where(Document.discovered_at <= datetime.combine(last, time.max, zone))
        active["to"] = last.isoformat()
    return query, active


@router.get("/history")
def history(  # noqa: PLR0917 - one parameter per filter
    ctx: CtxDep,
    account: str = "",
    status: str = "",
    type: str = "",
    start: str = "",
    end: str = "",
    page: int = 1,
) -> Response:
    require_user(ctx)
    query, active = _filtered(ctx, account, status, type, start, end)
    total = int(ctx.db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(page, 1), pages)
    docs = list(
        ctx.db.scalars(
            query.order_by(Document.discovered_at.desc(), Document.id.desc())
            .offset((page - 1) * PAGE_SIZE)
            .limit(PAGE_SIZE)
        )
    )
    accounts = list(ctx.db.scalars(select(Account).order_by(Account.name)))
    subs = {s.id: s.label for s in ctx.db.scalars(select(Subscription))}
    filters = {"account": account, "status": status, "type": type, "start": start, "end": end}
    return ctx.render(
        "history.html",
        docs=docs,
        accounts=accounts,
        account_names={a.id: a.name for a in accounts},
        sub_names=subs,
        filters=filters,
        active=active,
        statuses=list(DocumentStatus),
        types=WOOB_DOCUMENT_TYPES,
        page=page,
        pages=pages,
        total=total,
        page_query=lambda n: urlencode({**{k: v for k, v in filters.items() if v}, "page": n}),
        retryable=RETRYABLE,
        ignorable=IGNORABLE,
        paperless_base=paperless_ui.public_base(ctx),
        doc_link=paperless_ui.document_link,
        messages=MESSAGES,
        back=ctx.request.url.path + ("?" + ctx.request.url.query if ctx.request.url.query else ""),
    )


def _document(ctx: Ctx, document_id: int) -> Document:
    document = ctx.db.get(Document, document_id)
    if document is None:
        raise HTTPException(status_code=404)
    return document


def _back(ctx: Ctx, message: str) -> str:
    from paperwoob.web.security import safe_next  # noqa: PLC0415

    back = safe_next(ctx.form.get("back"), "/history")
    if not back.startswith("/history"):
        back = "/history"
    return back + ("&" if "?" in back else "?") + "msg=" + message


@router.post("/history/{document_id}/retry")
def retry(ctx: CtxDep, document_id: int) -> Response:
    """EF-62: a failed document is retried at the next synchronisation."""
    require_user(ctx)
    document = _document(ctx, document_id)
    if document.status in RETRYABLE:
        document.status = DocumentStatus.FAILED_TRANSIENT
        document.attempts = 0
        ctx.audit("document.retry", target=str(document.id))
        ctx.db.commit()
    return ctx.redirect(_back(ctx, "retried"))


@router.post("/history/{document_id}/ignore")
def ignore(ctx: CtxDep, document_id: int) -> Response:
    require_user(ctx)
    document = _document(ctx, document_id)
    if document.status in IGNORABLE:
        document.status = DocumentStatus.SKIPPED
        ctx.audit("document.ignore", target=str(document.id))
        ctx.db.commit()
    return ctx.redirect(_back(ctx, "ignored"))


# --------------------------------------------------------------------------- runs (EF-63)


@router.get("/runs")
def runs(ctx: CtxDep, page: int = 1) -> Response:
    require_user(ctx)
    total = int(ctx.db.scalar(select(func.count()).select_from(Run)) or 0)
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(page, 1), pages)
    rows = list(
        ctx.db.scalars(
            select(Run).order_by(Run.id.desc()).offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE)
        )
    )
    names = {a.id: a.name for a in ctx.db.scalars(select(Account))}
    return ctx.render("runs/list.html", runs=rows, names=names, page=page, pages=pages)


@router.get("/runs/{run_id}")
def run_detail(ctx: CtxDep, run_id: int) -> Response:
    require_user(ctx)
    run = ctx.db.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404)
    account = ctx.db.get(Account, run.account_id) if run.account_id else None
    return ctx.render("runs/detail.html", run=run, account=account)
