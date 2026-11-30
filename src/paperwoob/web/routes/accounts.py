"""Accounts (EF-10..14, EF-21..23, EF-31, EF-33, EF-34, EF-61)."""

from __future__ import annotations

import contextlib
import platform
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Any, Final

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from starlette.responses import Response

from paperwoob import audit, settings_store
from paperwoob.accounts import (
    AccountError,
    AccountService,
    validate_account_name,
)
from paperwoob.classification import (
    DEFAULT_TITLE_TEMPLATE,
    WOOB_DOCUMENT_TYPES,
    Mapping,
    TemplateError,
    render_title,
    title_values,
    validate_template,
)
from paperwoob.db.models import Account, Document, Run, Subscription, TypeMapping
from paperwoob.diagnostics import WOOB_TRACKER, render_bug_report
from paperwoob.enums import AccountStatus, DocumentStatus, InitialImportMode, RunMode, RunTrigger
from paperwoob.logging_setup import registry
from paperwoob.messages import N_
from paperwoob.paperless.client import PaperlessError
from paperwoob.providers.base import ModuleInfo, RemoteDocument
from paperwoob.web import account_form, paperless_ui, workers
from paperwoob.web.context import Ctx, Draft, page_context, require_reauth, require_user
from paperwoob.web.layout import ATTENTION

if TYPE_CHECKING:
    from paperwoob.sync.runner import SyncRunner

router = APIRouter(prefix="/accounts")
CtxDep = Annotated[Ctx, Depends(page_context)]

MESSAGES: Final = {
    "created": N_("Account created."),
    "saved": N_("Changes saved."),
    "sync_started": N_("Synchronisation started. Refresh this page to follow it."),
    "simulation_started": N_("Simulation started: its result will be in the run log."),
    "already_running": N_("A synchronisation of this account is already queued or running."),
    "disabled": N_("This account is disabled."),
    "enabled": N_("Account enabled."),
    "account_disabled": N_("Account disabled."),
    "session_forgotten": N_("The website session was forgotten: the next run logs in again."),
    "no_paperless": N_("Configure Paperless in the settings first."),
    "paperless_suspended": N_("Paperless refused the API token: fix it in the settings first."),
    "deleted": N_("Account deleted."),
    "schedule": N_("Schedule saved."),
    "diagnostic_started": N_("Diagnostic started. Refresh this page to follow it."),
    "diagnostic_gone": N_("This archive was already downloaded or has expired."),
}


def _account(ctx: Ctx, account_id: int) -> Account:
    # Authentication first: a 404 must not tell visitors which ids exist.
    require_user(ctx)
    account = ctx.db.get(Account, account_id)
    if account is None:
        raise HTTPException(status_code=404)
    return account


def _summaries(ctx: Ctx, accounts: list[Account]) -> dict[int, dict[str, Any]]:
    """Per account: subscriptions, imported documents, last run counters."""
    result: dict[int, dict[str, Any]] = {
        a.id: {"subs": [], "imported": 0, "new": 0} for a in accounts
    }
    for sub in ctx.db.scalars(select(Subscription).order_by(Subscription.label)):
        if sub.account_id in result:
            result[sub.account_id]["subs"].append(sub)
    rows = ctx.db.execute(
        select(Document.account_id, func.count())
        .where(Document.status.in_([DocumentStatus.IMPORTED, DocumentStatus.IMPORTED_DUPLICATE]))
        .group_by(Document.account_id)
    )
    for account_id, count in rows:
        if account_id in result:
            result[account_id]["imported"] = int(count)
    for account in accounts:
        run = ctx.db.scalar(
            select(Run)
            .where(Run.account_id == account.id, Run.mode == RunMode.NORMAL)
            .order_by(Run.id.desc())
            .limit(1)
        )
        result[account.id]["new"] = int((run.counters or {}).get("imported", 0)) if run else 0
        result[account.id]["last_run"] = run
    return result


# --------------------------------------------------------------------------- list


@router.get("")
def account_list(ctx: CtxDep) -> Response:
    require_user(ctx)
    accounts = AccountService(ctx.db, ctx.vault).all()
    return ctx.render(
        "accounts/list.html",
        accounts=accounts,
        summaries=_summaries(ctx, accounts),
        messages=MESSAGES,
    )


# --------------------------------------------------------------------------- creation (EF-10)


def _offered_types(info: ModuleInfo) -> list[str]:
    offered = [t for t in info.accepted_document_types if t in WOOB_DOCUMENT_TYPES]
    return offered or list(WOOB_DOCUMENT_TYPES)


def _form_page(
    ctx: Ctx,
    info: ModuleInfo,
    *,
    mode: str,
    account: Account | None = None,
    values: dict[str, str],
    secrets_set: set[str],
    modes: dict[str, str],
    errors: dict[str, str],
    general_errors: list[str],
    name: str,
    doc_types: list[str] | None,
    draft_key: str,
    test: workers.LoginTest | None = None,
    initial: account_form.ImportChoice | None = None,
    status_code: int = 200,
) -> Response:
    essential, advanced = account_form.views(
        info, values=values, secrets_set=secrets_set, modes=modes, errors=errors
    )
    offered = _offered_types(info)
    return ctx.render(
        "accounts/form.html",
        status_code=status_code,
        mode=mode,
        account=account,
        info=info,
        essential=essential,
        advanced=advanced,
        general_errors=general_errors,
        name=name,
        offered_types=offered,
        selected_types=offered if doc_types is None else doc_types,
        draft_key=draft_key,
        test=test,
        initial=initial or account_form.ImportChoice(mode=InitialImportMode.ALL, since=None),
    )


def _choose_module(ctx: Ctx, error: str = "") -> Response:
    """Installed modules first, then the document modules of the catalogue,
    installed when chosen (WM-22)."""
    from paperwoob.modules.catalogue import offers  # noqa: PLC0415

    installed = workers.installed_modules(ctx.settings)
    catalogue = offers(ctx.db)
    installable = [
        offer
        for name, offer in sorted(catalogue.items())
        if name not in installed
        and offer.entry.compatible
        and "CapDocument" in offer.entry.capabilities
    ]
    descriptions = {name: offer.entry.description for name, offer in catalogue.items()}
    return ctx.render(
        "accounts/choose_module.html",
        modules=installed,
        installable=installable,
        descriptions=descriptions,
        error=error,
    )


@router.get("/new")
def new_account(ctx: CtxDep, module: str = "") -> Response:
    require_user(ctx)
    if not module:
        return _choose_module(ctx)
    if module not in workers.installed_modules(ctx.settings):
        from paperwoob.modules.catalogue import offers  # noqa: PLC0415

        offer = offers(ctx.db).get(module)
        if offer is None or not offer.entry.compatible:
            raise HTTPException(status_code=404)
        return ctx.render("accounts/install_module.html", offer=offer)
    try:
        info = ctx.services.modules.get(ctx.settings, module)
    except workers.ModuleUnavailable as exc:
        return _choose_module(ctx, str(exc))
    if not info.document_capable:
        return _choose_module(
            ctx, ctx.t.gettext("This module does not provide documents (CapDocument).")
        )
    return _form_page(
        ctx,
        info,
        mode="new",
        values={},
        secrets_set=set(),
        modes={},
        errors={},
        general_errors=[],
        name=info.name.capitalize(),
        doc_types=None,
        draft_key="",
    )


def _draft(ctx: Ctx, key: str, module: str) -> tuple[str, Draft]:
    session_hash = ctx.my_session.id_hash
    draft = ctx.services.drafts.get(key)
    if draft is None or draft.session_hash != session_hash or draft.module != module:
        draft = Draft(session_hash, module)
        key = ctx.services.drafts.put(draft)
    return key, draft


def _translate_errors(ctx: Ctx, errors: dict[str, str]) -> dict[str, str]:
    return {key: ctx.t.gettext(message) for key, message in errors.items()}


@router.post("/new")
def create_account(ctx: CtxDep) -> Response:
    require_user(ctx)
    form = ctx.form
    module = form.get("module")
    if module not in workers.installed_modules(ctx.settings):
        raise HTTPException(status_code=404)
    try:
        info = ctx.services.modules.get(ctx.settings, module)
    except workers.ModuleUnavailable:
        return ctx.redirect("/accounts/new")
    draft_key, draft = _draft(ctx, form.get("draft"), module)
    submission = account_form.parse(info, form, known_secrets=draft.secrets)
    draft.secrets.update(submission.typed_secrets)
    for value in draft.secrets.values():
        registry.register(value)  # masked in every log line (ES-06)
    errors = _translate_errors(ctx, submission.errors)
    general: list[str] = []
    name = form.get("name").strip()
    try:
        name = validate_account_name(name)
    except AccountError:
        general.append(ctx.t.gettext("Give the account a name (100 characters at most)."))
    offered = _offered_types(info)
    doc_types = account_form.parse_doc_types(form, offered)
    if doc_types == []:
        general.append(ctx.t.gettext("Choose at least one type of document."))
    initial = account_form.parse_initial_import(form)
    if initial.error:
        general.append(ctx.t.gettext(initial.error))
    test = None
    if not errors and not general:
        bad = workers.validate(ctx.settings, module, submission.params)
        for key in bad:
            errors[key] = ctx.t.gettext("The module refuses this value.")
    if not errors and not general and form.get("action") == "test":
        test = workers.test_login(ctx.settings, module, f"test-{module}", submission.params)
    elif not errors and not general:
        service = AccountService(ctx.db, ctx.vault)
        try:
            account = service.create(
                name, module, submission.params, submission.modes, actor=ctx.actor
            )
        except AccountError:
            general.append(ctx.t.gettext("An account with this name already exists."))
        else:
            account.doc_types = doc_types
            account.initial_import_mode = initial.mode
            account.initial_import_since = initial.since
            ctx.db.commit()
            ctx.services.drafts.pop(draft_key)
            return ctx.redirect(f"/accounts/{account.id}?msg=created")
    return _form_page(
        ctx,
        info,
        mode="new",
        values={k: v for k, v in submission.params.items() if k not in draft.secrets},
        secrets_set=set(draft.secrets),
        modes=submission.modes,
        errors=errors,
        general_errors=general,
        name=name,
        doc_types=doc_types,
        draft_key=draft_key,
        test=test,
        initial=initial,
        status_code=400 if (errors or general) else 200,
    )


# --------------------------------------------------------------------------- detail


def _type_table(ctx: Ctx) -> dict[str, int]:
    return {
        row.woob_type: row.paperless_document_type_id for row in ctx.db.scalars(select(TypeMapping))
    }


def _sample_document(ctx: Ctx, account: Account) -> tuple[str, RemoteDocument]:
    """The latest document of the account, for the title preview."""
    doc = ctx.db.scalar(
        select(Document)
        .where(Document.account_id == account.id)
        .order_by(Document.discovered_at.desc())
        .limit(1)
    )
    sub = ctx.db.get(Subscription, doc.subscription_id) if doc and doc.subscription_id else None
    if doc is None:
        sample = RemoteDocument(
            id="1234", subscription_id="sub", label=ctx.t.gettext("Bill, November"), type="bill"
        )
        return ctx.t.gettext("Main subscription"), sample
    return (sub.label if sub else ""), RemoteDocument(
        id=doc.remote_id or str(doc.id),
        subscription_id=sub.remote_id if sub else "sub",
        label=doc.label,
        date=doc.doc_date,
        type=doc.doc_type,
    )


def preview_title(ctx: Ctx, account: Account, template: str) -> tuple[str, str]:
    """(rendered title, error message) for EF-23's live preview."""
    template = template or DEFAULT_TITLE_TEMPLATE
    try:
        validate_template(template)
    except TemplateError as exc:
        return "", str(exc)
    sub_label, sample = _sample_document(ctx, account)
    values = title_values(account=account.name, subscription=sub_label, document=sample)
    return render_title(template, values), ""


@router.get("/{account_id}")
def account_detail(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    return _detail_page(ctx, _account(ctx, account_id))


def _detail_page(
    ctx: Ctx,
    account: Account,
    *,
    errors: list[str] | None = None,
    status_code: int = 200,
    schedule_error: str = "",
    schedule_value: str | None = None,
    login: dict[str, Any] | None = None,
) -> Response:
    from paperwoob.scheduler import global_schedule  # noqa: PLC0415

    subs = list(
        ctx.db.scalars(
            select(Subscription)
            .where(Subscription.account_id == account.id)
            .order_by(Subscription.label)
        )
    )
    docs = list(
        ctx.db.scalars(
            select(Document)
            .where(Document.account_id == account.id)
            .order_by(Document.discovered_at.desc(), Document.id.desc())
            .limit(8)
        )
    )
    runs = list(
        ctx.db.scalars(
            select(Run).where(Run.account_id == account.id).order_by(Run.id.desc()).limit(5)
        )
    )
    offered = list(WOOB_DOCUMENT_TYPES)
    with contextlib.suppress(workers.ModuleUnavailable):
        offered = _offered_types(ctx.services.modules.get(ctx.settings, account.module))
    mapping = Mapping.model_validate(account.mapping or {})
    lists = paperless_ui.load(ctx)
    title, title_error = preview_title(ctx, account, mapping.title or "")
    sub_names = {s.id: s.label for s in subs}
    base = paperless_ui.public_base(ctx)
    service = AccountService(ctx.db, ctx.vault)
    return ctx.render(
        "accounts/detail.html",
        status_code=status_code,
        errors=errors or [],
        account=account,
        subs=subs,
        sub_names=sub_names,
        docs=docs,
        runs=runs,
        offered_types=offered,
        mapping=mapping,
        lists=lists,
        type_table=_type_table(ctx),
        title_preview=title,
        title_error=title_error,
        default_title=DEFAULT_TITLE_TEMPLATE,
        paperless_base=base,
        doc_link=paperless_ui.document_link,
        ask_fields=service.ask_fields(account),
        queued=ctx.services.runner.is_queued(account.name) if ctx.services.runner else False,
        attention=account.status in ATTENTION,
        bug_report=account.status is AccountStatus.MODULE_ERROR
        and _bug_report_run(ctx, account) is not None,
        messages=MESSAGES,
        system_tag=settings_store.system_tag(ctx.db),
        year_tag=settings_store.year_tag(ctx.db),
        global_schedule=global_schedule(ctx.db, ctx.settings),
        schedule_value=account.schedule or "" if schedule_value is None else schedule_value,
        schedule_error=schedule_error,
        login=login,
    )


@router.post("/{account_id}/schedule")
def save_schedule(ctx: CtxDep, account_id: int) -> Response:
    """EF-30: an account may replace the global schedule."""
    from paperwoob.cron import validate_cron  # noqa: PLC0415

    account = _account(ctx, account_id)
    value = ctx.form.get("schedule")[:200].strip()
    if value:
        try:
            value = validate_cron(value)
        except ValueError:
            return _detail_page(
                ctx,
                account,
                status_code=400,
                schedule_value=value,
                schedule_error=ctx.t.gettext(
                    "This is not a valid cron expression (five fields, for example 0 6 * * 1)."
                ),
            )
    account.schedule = value or None
    ctx.audit("account.schedule", target=account.name, schedule=account.schedule or "global")
    ctx.db.commit()
    if ctx.services.scheduler is not None:
        ctx.services.scheduler.reconcile()
    return ctx.redirect(f"/accounts/{account.id}?msg=schedule")


# --------------------------------------------------------------------------- synchronisation


def _start(
    ctx: Ctx,
    account: Account,
    *,
    dry_run: bool,
    asked: dict[str, str],
    login: bool = False,
) -> Response:
    """Queue a run; ``login``: interactive, followed on the login window (EF-51)."""
    from paperwoob.sync.engine import PAPERLESS_ALERT  # noqa: PLC0415
    from paperwoob.web.layout import paperless_configured  # noqa: PLC0415

    base = f"/accounts/{account.id}?msg="
    alert = settings_store.get_alert(ctx.db, PAPERLESS_ALERT)
    runner = ctx.services.runner
    refusal = (
        "disabled"
        if not account.enabled or account.status is AccountStatus.DISABLED
        else "no_paperless"
        if not paperless_configured(ctx)
        else "paperless_suspended"
        if alert and alert.get("kind") == "paperless_auth"
        else "already_running"
        if runner is None or runner.is_queued(account.name)
        else None
    )
    if refusal is not None or runner is None:
        return ctx.redirect(base + (refusal or "already_running"))
    if login:
        return _start_login(ctx, account, runner, asked)
    if runner.submit(account.name, dry_run=dry_run, asked_secrets=asked) is None:
        return ctx.redirect(base + "already_running")
    return ctx.redirect(base + ("simulation_started" if dry_run else "sync_started"))


def _start_login(ctx: Ctx, account: Account, runner: SyncRunner, asked: dict[str, str]) -> Response:
    """EF-51: the login window follows the run created here (its own result)."""
    from paperwoob.sync import batch  # noqa: PLC0415

    run = batch.queue_run(ctx.db, account, RunTrigger.MANUAL)
    ctx.audit("account.login_started", target=account.name)
    ctx.db.commit()
    started = runner.submit(
        account.name,
        asked_secrets=asked,
        interaction_handler=ctx.services.interactions.handler(account.id),
        run_id=run.id,
    )
    if started is None:
        batch.cancel_queued(ctx.db, run.id, "already queued or running")
        return ctx.redirect(f"/accounts/{account.id}?msg=already_running")
    return ctx.redirect(f"/accounts/{account.id}/login?run={run.id}")


@router.post("/sync-all")
def sync_all(ctx: CtxDep) -> Response:
    """EF-31: every enabled account that needs no typed secret."""
    from paperwoob.web.layout import paperless_configured  # noqa: PLC0415

    require_user(ctx)
    if not paperless_configured(ctx):
        return ctx.redirect("/?msg=no_paperless")
    service = AccountService(ctx.db, ctx.vault)
    runner = ctx.services.runner
    started = 0
    for account in service.all():
        if not account.enabled or account.status is AccountStatus.DISABLED:
            continue
        if service.ask_fields(account) or runner is None:
            continue
        if runner.submit(account.name) is not None:
            started += 1
    return ctx.redirect("/?msg=" + ("sync_all_started" if started else "sync_all_none"))


@router.get("/{account_id}/sync")
def sync_form(ctx: CtxDep, account_id: int, dry_run: int = 0, login: int = 0) -> Response:
    """WM-33: secrets "asked at each connection" are typed here, never stored."""
    require_user(ctx)
    account = _account(ctx, account_id)
    fields = AccountService(ctx.db, ctx.vault).ask_fields(account)
    if not fields:
        return ctx.redirect(f"/accounts/{account.id}")
    action = "login" if login else "simulate" if dry_run else "sync"
    return ctx.render("accounts/ask_secrets.html", account=account, fields=fields, action=action)


@router.post("/{account_id}/sync")
def sync_now(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    asked = _asked_secrets(ctx, account)
    if asked is None:
        return ctx.redirect(f"/accounts/{account.id}/sync")
    return _start(ctx, account, dry_run=False, asked=asked)


@router.post("/{account_id}/simulate")
def simulate(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    asked = _asked_secrets(ctx, account)
    if asked is None:
        return ctx.redirect(f"/accounts/{account.id}/sync?dry_run=1")
    return _start(ctx, account, dry_run=True, asked=asked)


def _asked_secrets(ctx: Ctx, account: Account) -> dict[str, str] | None:
    fields = AccountService(ctx.db, ctx.vault).ask_fields(account)
    asked = {key: ctx.form.get(f"secret-{key}")[:4000] for key in fields}
    if any(not value for value in asked.values()):
        return None
    for value in asked.values():
        registry.register(value)
    return asked


# --------------------------------------------------------------------------- subscriptions (EF-13)


@router.post("/{account_id}/subscriptions")
def save_subscriptions(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    form = ctx.form
    offered = list(WOOB_DOCUMENT_TYPES)
    for sub in ctx.db.scalars(select(Subscription).where(Subscription.account_id == account.id)):
        if not form.has(f"present-{sub.id}"):
            continue
        sub.enabled = form.bool(f"enabled-{sub.id}")
        selected = [t for t in form.getlist(f"types-{sub.id}") if t in offered]
        account_types = account.doc_types
        if selected and (account_types is None or set(selected) != set(account_types)):
            sub.doc_types = selected
        elif selected:
            sub.doc_types = None
    ctx.audit("account.updated", target=account.name, part="subscriptions")
    ctx.db.commit()
    return ctx.redirect(f"/accounts/{account.id}?msg=saved")


# ------------------------------------------------------------------- classification (EF-21..23)


def _optional_id(value: str) -> int | None:
    return int(value) if value.isdigit() else None


@router.post("/{account_id}/preview")
def title_preview(ctx: CtxDep, account_id: int) -> Response:
    """HTMX partial: the title preview next to the template field (EF-23)."""
    require_user(ctx)
    account = _account(ctx, account_id)
    title, error = preview_title(ctx, account, ctx.form.get("title")[:500])
    return ctx.render("accounts/_title_preview.html", title_preview=title, title_error=error)


@router.post("/{account_id}/classification")
def save_classification(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    form = ctx.form
    title = form.get("title").strip()[:500]
    errors: list[str] = []
    if title:
        try:
            validate_template(title)
        except TemplateError as exc:
            errors.append(str(exc))
    tags = [int(t) for t in form.getlist("tags") if t.isdigit()][:100]
    correspondent = _optional_id(form.get("correspondent"))
    new_correspondent = form.get("new_correspondent").strip()[:128]
    new_tags = [t.strip()[:128] for t in form.get("new_tags").split(",") if t.strip()][:20]
    if not errors and (new_correspondent or new_tags):
        try:
            with paperless_ui.client(ctx) as paperless:
                if paperless is None:
                    errors.append(ctx.t.gettext("Paperless is not configured yet."))
                else:
                    if new_correspondent:
                        correspondent = paperless.create_object(
                            "correspondents", new_correspondent
                        ).id
                    for tag in new_tags:
                        tags.append(paperless.create_object("tags", tag).id)
        except PaperlessError as error:
            errors.append(
                ctx.t.gettext("Paperless refused to create it: {reason}", reason=error.message)
            )
    if errors:
        return _detail_page(ctx, account, errors=errors, status_code=400)
    mapping = Mapping(
        correspondent=correspondent,
        document_type=_optional_id(form.get("document_type")),
        storage_path=_optional_id(form.get("storage_path")),
        tags=tags or None,
        title=title or None,
    )
    account.mapping = mapping.model_dump(exclude_none=True)
    ctx.audit("account.updated", target=account.name, part="classification")
    ctx.db.commit()
    return ctx.redirect(f"/accounts/{account.id}?msg=saved")


# --------------------------------------------------------------------------- edition (EF-12)


@router.get("/{account_id}/edit")
def edit_account(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/edit")
    try:
        info = ctx.services.modules.get(ctx.settings, account.module)
    except workers.ModuleUnavailable as exc:
        return ctx.render("accounts/unavailable.html", account=account, error=str(exc))
    service = AccountService(ctx.db, ctx.vault)
    params = service.params(account)
    secrets = {f.key for f in info.fields if f.masked and f.key in params}
    return _form_page(
        ctx,
        info,
        mode="edit",
        account=account,
        values={k: v for k, v in params.items() if k not in secrets},
        secrets_set=secrets,
        modes=dict(account.secret_modes),
        # WM-34: what the last module update added or changed stands out.
        errors={
            key: ctx.t.gettext("New or changed by the last module update: check this value.")
            for key in (account.review_fields or [])
        }
        if account.needs_review
        else {},
        general_errors=[],
        name=account.name,
        doc_types=account.doc_types,
        draft_key="",
        initial=account_form.ImportChoice(
            mode=account.initial_import_mode or InitialImportMode.ALL,
            since=account.initial_import_since,
        ),
    )


@router.post("/{account_id}/edit")
def update_account(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/edit")
    try:
        info = ctx.services.modules.get(ctx.settings, account.module)
    except workers.ModuleUnavailable:
        return ctx.redirect(f"/accounts/{account.id}")
    form = ctx.form
    service = AccountService(ctx.db, ctx.vault)
    current = service.params(account)
    secret_keys = {f.key for f in info.fields if f.masked}
    known = {k: v for k, v in current.items() if k in secret_keys}
    submission = account_form.parse(info, form, known_secrets=known, previous=current)
    for value in submission.typed_secrets.values():
        registry.register(value)
    errors = _translate_errors(ctx, submission.errors)
    general: list[str] = []
    name = form.get("name").strip()
    try:
        name = validate_account_name(name)
    except AccountError:
        general.append(ctx.t.gettext("Give the account a name (100 characters at most)."))
    if name != account.name and ctx.db.scalar(select(Account.id).where(Account.name == name)):
        general.append(ctx.t.gettext("An account with this name already exists."))
    offered = _offered_types(info)
    doc_types = account_form.parse_doc_types(form, offered)
    if doc_types == []:
        general.append(ctx.t.gettext("Choose at least one type of document."))
    if not errors and not general:
        for key in workers.validate(ctx.settings, account.module, submission.params):
            errors[key] = ctx.t.gettext("The module refuses this value.")
    if errors or general:
        return _form_page(
            ctx,
            info,
            mode="edit",
            account=account,
            values={k: v for k, v in submission.params.items() if k not in secret_keys},
            secrets_set=set(known) | set(submission.typed_secrets),
            modes=submission.modes,
            errors=errors,
            general_errors=general,
            name=name,
            doc_types=doc_types,
            draft_key="",
            status_code=400,
        )
    account.name = name
    account.secret_modes = dict(submission.modes)
    service.set_params(account, submission.params)
    account.doc_types = doc_types
    if account.status is AccountStatus.INVALID_CREDENTIALS and submission.typed_secrets:
        service.set_status(account, AccountStatus.NEW)
    if account.needs_review:
        account.needs_review = False
        account.review_fields = None
        if account.status is AccountStatus.CONFIG_REVIEW:
            service.set_status(account, AccountStatus.NEW)
    if submission.typed_secrets:
        ctx.audit(
            "account.secret_changed", target=account.name, fields=sorted(submission.typed_secrets)
        )
    ctx.audit("account.updated", target=account.name, part="parameters")
    ctx.db.commit()
    return ctx.redirect(f"/accounts/{account.id}?msg=saved")


@router.post("/{account_id}/toggle")
def toggle_account(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    service = AccountService(ctx.db, ctx.vault)
    if account.enabled:
        account.enabled = False
        service.set_status(account, AccountStatus.DISABLED)
        message = "account_disabled"
    else:
        account.enabled = True
        service.set_status(account, AccountStatus.NEW)
        message = "enabled"
    ctx.audit("account.updated", target=account.name, part="enabled", enabled=account.enabled)
    ctx.db.commit()
    return ctx.redirect(f"/accounts/{account.id}?msg={message}")


@router.post("/{account_id}/forget-session")
def forget_session(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    AccountService(ctx.db, ctx.vault).forget_session(account, actor=ctx.actor)
    ctx.db.commit()
    return ctx.redirect(f"/accounts/{account.id}?msg=session_forgotten")


# --------------------------------------------------------------------------- diagnostic (spec 4.7)


@router.get("/{account_id}/diagnostic")
def diagnostic_page(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/diagnostic")
    runner = ctx.services.runner
    return ctx.render(
        "accounts/diagnostic.html",
        account=account,
        fields=AccountService(ctx.db, ctx.vault).ask_fields(account),
        queued=runner.is_queued(account.name) if runner else False,
        ready=runner.diagnostics.ready(account.name) if runner else None,
        messages=MESSAGES,
    )


@router.post("/{account_id}/diagnostic")
def start_diagnostic(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/diagnostic")
    page = f"/accounts/{account.id}/diagnostic"
    if not account.enabled or account.status is AccountStatus.DISABLED:
        return ctx.redirect(f"/accounts/{account.id}?msg=disabled")
    asked = _asked_secrets(ctx, account)
    if asked is None:
        return ctx.redirect(page)
    runner = ctx.services.runner
    capture = ctx.form.bool("capture_http")
    submitted = (
        runner.submit(account.name, asked_secrets=asked, diagnostic=True, capture_http=capture)
        if runner
        else None
    )
    if submitted is None:
        return ctx.redirect(f"/accounts/{account.id}?msg=already_running")
    audit.record(
        ctx.db,
        "account.diagnostic_started",
        actor=ctx.actor,
        target=account.name,
        details={"capture_http": capture},
    )
    ctx.db.commit()
    return ctx.redirect(page + "?msg=diagnostic_started")


@router.post("/{account_id}/diagnostic/download")
def download_diagnostic(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/diagnostic")
    runner = ctx.services.runner
    archive = runner.diagnostics.take(account.name) if runner else None
    if archive is None:
        return ctx.redirect(f"/accounts/{account.id}/diagnostic?msg=diagnostic_gone")
    audit.record(
        ctx.db,
        "account.diagnostic_downloaded",
        actor=ctx.actor,
        target=account.name,
        details={"bytes": len(archive)},
    )
    ctx.db.commit()
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Response(
        archive,
        media_type="application/zip",
        headers={
            "Content-Disposition": (
                f'attachment; filename="paperwoob-diagnostic-{account.id}-{stamp}.zip"'
            ),
            "Cache-Control": "no-store",
        },
    )


# --------------------------------------------------------------------------- bug report (WM-61)


@router.get("/{account_id}/bug-report")
def bug_report(ctx: CtxDep, account_id: int) -> Response:
    require_user(ctx)
    account = _account(ctx, account_id)
    run = _bug_report_run(ctx, account)
    if run is None or not run.bug_report:
        return ctx.redirect(f"/accounts/{account.id}")
    text = render_bug_report(
        module=account.module, details=run.bug_report, python=platform.python_version()
    )
    return ctx.render(
        "accounts/bug_report.html", account=account, report=text, run=run, tracker=WOOB_TRACKER
    )


def _bug_report_run(ctx: Ctx, account: Account) -> Run | None:
    runs = ctx.db.scalars(
        select(Run).where(Run.account_id == account.id).order_by(Run.id.desc()).limit(20)
    )
    return next((run for run in runs if run.bug_report), None)


@router.get("/{account_id}/delete")
def delete_page(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/delete")
    count = int(
        ctx.db.scalar(
            select(func.count()).select_from(Document).where(Document.account_id == account.id)
        )
        or 0
    )
    return ctx.render("accounts/delete.html", account=account, documents=count)


@router.post("/{account_id}/delete")
def delete_account(ctx: CtxDep, account_id: int) -> Response:
    account = _account(ctx, account_id)
    require_reauth(ctx, f"/accounts/{account_id}/delete")
    if ctx.form.get("confirm_name").strip() != account.name:
        return ctx.redirect(f"/accounts/{account.id}/delete?error=name")
    AccountService(ctx.db, ctx.vault).delete(
        account, keep_history=ctx.form.bool("keep_history"), actor=ctx.actor
    )
    ctx.db.commit()
    return ctx.redirect("/accounts?msg=deleted")
