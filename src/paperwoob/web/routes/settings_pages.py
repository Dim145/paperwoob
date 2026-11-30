"""Settings (EF-65)."""

from __future__ import annotations

from typing import Annotated, Final

from fastapi import APIRouter, Depends
from sqlalchemy import delete, select
from starlette.responses import Response

from paperwoob import notifications, settings_store
from paperwoob.classification import CUSTOM_FIELD_SOURCES, WOOB_DOCUMENT_TYPES
from paperwoob.cron import validate_cron
from paperwoob.db.models import CustomFieldMapping, TypeMapping
from paperwoob.messages import N_
from paperwoob.paperless import configure
from paperwoob.paperless.target import env_locked
from paperwoob.scheduler import SCHEDULE_SETTING, global_schedule
from paperwoob.web import paperless_ui
from paperwoob.web.context import LANGUAGE_SETTING, Ctx, page_context, require_reauth, require_user
from paperwoob.web.i18n import LANGUAGES

router = APIRouter()
CtxDep = Annotated[Ctx, Depends(page_context)]

MESSAGES: Final = {
    "saved": N_("Settings saved."),
    "paperless_ok": N_("Connected to Paperless: the token can be used."),
    "language": N_("Language changed."),
    "schedule": N_("Schedule saved."),
    "notify_urls": N_("Notification addresses saved."),
    "notify_removed": N_("Notification addresses removed."),
    "notify_events": N_("Notification events saved."),
}
_TAG_MAX: Final = 128


def _render(
    ctx: Ctx,
    *,
    outcome: configure.CheckOutcome | None = None,
    error: str = "",
    schedule_error: str = "",
    schedule_value: str | None = None,
    notify_error: str = "",
    notify_test: bool | None = None,
    status_code: int = 200,
) -> Response:
    lists = paperless_ui.load(ctx)
    types = {r.woob_type: r.paperless_document_type_id for r in ctx.db.scalars(select(TypeMapping))}
    fields = {
        r.source_field: r.paperless_custom_field_id
        for r in ctx.db.scalars(
            select(CustomFieldMapping).where(CustomFieldMapping.account_id.is_(None))
        )
    }
    return ctx.render(
        "settings.html",
        status_code=status_code,
        locked=env_locked(ctx.settings),
        paperless_url=ctx.settings.paperless_url
        or settings_store.get(ctx.db, settings_store.PAPERLESS_URL)
        or "",
        public_url=(ctx.settings.paperless_public_url if ctx.settings.paperless_url else None)
        or settings_store.get(ctx.db, settings_store.PAPERLESS_PUBLIC_URL)
        or "",
        outcome=outcome,
        error=error,
        lists=lists,
        type_table=types,
        field_table=fields,
        woob_types=WOOB_DOCUMENT_TYPES,
        field_sources=CUSTOM_FIELD_SOURCES,
        system_tag=settings_store.system_tag(ctx.db) or "",
        year_tag=settings_store.year_tag(ctx.db),
        schedule=schedule_value
        if schedule_value is not None
        else global_schedule(ctx.db, ctx.settings),
        schedule_locked=ctx.settings.schedule_locked,
        schedule_error=schedule_error,
        timezone=ctx.settings.timezone,
        jitter=ctx.settings.schedule_jitter,
        notify={
            "locked": notifications.urls_locked(ctx.settings),
            "count": len(ctx.settings.apprise_urls)
            if notifications.urls_locked(ctx.settings)
            else notifications.stored_url_count(ctx.db, ctx.vault),
            "events": {e.value for e in notifications.enabled_events(ctx.db)},
            "labels": {e.value: label for e, label in notifications.EVENT_LABELS.items()},
            "threshold": notifications.failure_threshold(ctx.db),
            "base_url": ctx.settings.base_url,
            "error": notify_error,
            "test": notify_test,
        },
        messages=MESSAGES,
    )


@router.get("/settings")
def settings_page(ctx: CtxDep) -> Response:
    require_user(ctx)
    return _render(ctx)


@router.post("/settings/paperless")
def save_paperless(ctx: CtxDep) -> Response:
    """ES-24: changing the Paperless settings needs a recent re-authentication."""
    require_reauth(ctx, "/settings")
    form = ctx.form
    try:
        configure.save(
            ctx.db,
            ctx.vault,
            ctx.settings,
            url=form.get("url"),
            public_url=form.get("public_url"),
            token=form.get("token"),
            actor=ctx.actor,
        )
    except configure.ConfigureError as exc:
        ctx.db.rollback()
        return _render(ctx, error=ctx.t.gettext(str(exc)), status_code=400)
    outcome = configure.check(ctx.db, ctx.vault, ctx.settings)
    ctx.db.commit()
    return _render(ctx, outcome=outcome)


@router.post("/settings/paperless/check")
def check_paperless(ctx: CtxDep) -> Response:
    require_user(ctx)
    outcome = configure.check(ctx.db, ctx.vault, ctx.settings)
    ctx.db.commit()
    return _render(ctx, outcome=outcome)


@router.post("/settings/classification")
def save_classification(ctx: CtxDep) -> Response:
    """EF-20 type table, EF-25 tags, WM-44 custom fields."""
    require_user(ctx)
    form = ctx.form
    tag = form.get("system_tag").strip()[:_TAG_MAX]
    if tag != (settings_store.system_tag(ctx.db) or ""):
        settings_store.set_value(ctx.db, settings_store.SYSTEM_TAG, tag or "", actor=ctx.actor)
    year = "true" if form.bool("year_tag") else "false"
    if (year == "true") != settings_store.year_tag(ctx.db):
        settings_store.set_value(ctx.db, settings_store.YEAR_TAG, year, actor=ctx.actor)
    for woob_type in WOOB_DOCUMENT_TYPES:
        value = form.get(f"type-{woob_type}")
        row = ctx.db.get(TypeMapping, woob_type)
        if value.isdigit():
            if row is None:
                ctx.db.add(TypeMapping(woob_type=woob_type, paperless_document_type_id=int(value)))
            else:
                row.paperless_document_type_id = int(value)
        elif row is not None:
            ctx.db.delete(row)
    for source in CUSTOM_FIELD_SOURCES:
        value = form.get(f"field-{source}")
        ctx.db.execute(
            delete(CustomFieldMapping).where(
                CustomFieldMapping.source_field == source, CustomFieldMapping.account_id.is_(None)
            )
        )
        if value.isdigit():
            ctx.db.add(
                CustomFieldMapping(source_field=source, paperless_custom_field_id=int(value))
            )
    ctx.audit("settings.changed", target="classification")
    ctx.db.commit()
    return ctx.redirect("/settings?msg=saved#classification")


@router.post("/settings/schedule")
def save_schedule(ctx: CtxDep) -> Response:
    """EF-30, EF-65: the global schedule, unless the environment sets it."""
    require_user(ctx)
    if ctx.settings.schedule_locked:
        return ctx.redirect("/settings#schedule")
    value = ctx.form.get("schedule")[:200]
    try:
        expression = validate_cron(value)
    except ValueError:
        return _render(
            ctx,
            schedule_error=ctx.t.gettext(
                "This is not a valid cron expression (five fields, for example 0 6 * * 1)."
            ),
            schedule_value=value,
            status_code=400,
        )
    settings_store.set_value(ctx.db, SCHEDULE_SETTING, expression, actor=ctx.actor)
    ctx.db.commit()
    if ctx.services.scheduler is not None:
        ctx.services.scheduler.reconcile()
    return ctx.redirect("/settings?msg=schedule#schedule")


@router.post("/settings/notifications/urls")
def save_notification_urls(ctx: CtxDep) -> Response:
    """EF-70; ES-24: the addresses hold tokens, changing them needs a re-authentication."""
    require_reauth(ctx, "/settings")
    if notifications.urls_locked(ctx.settings):
        return ctx.redirect("/settings#notifications")
    try:
        notifications.save_urls(ctx.db, ctx.vault, ctx.form.get("urls")[:20000], actor=ctx.actor)
    except notifications.NotificationError as exc:
        ctx.db.rollback()
        return _render(ctx, notify_error=ctx.t.gettext(str(exc)), status_code=400)
    ctx.db.commit()
    return ctx.redirect("/settings?msg=notify_urls#notifications")


@router.post("/settings/notifications/urls/remove")
def remove_notification_urls(ctx: CtxDep) -> Response:
    require_reauth(ctx, "/settings")
    if not notifications.urls_locked(ctx.settings):
        notifications.clear_urls(ctx.db, ctx.vault, actor=ctx.actor)
        ctx.db.commit()
    return ctx.redirect("/settings?msg=notify_removed#notifications")


@router.post("/settings/notifications/events")
def save_notification_events(ctx: CtxDep) -> Response:
    """EF-71: each event enabled separately."""
    require_user(ctx)
    chosen = set(ctx.form.getlist("event"))
    events = [event for event in notifications.Event if event.value in chosen]
    threshold = ctx.form.get("threshold").strip()
    notifications.save_events(
        ctx.db,
        events,
        int(threshold)
        if threshold.isdigit() and len(threshold) < 4
        else notifications.DEFAULT_THRESHOLD,
        actor=ctx.actor,
    )
    ctx.db.commit()
    return ctx.redirect("/settings?msg=notify_events#notifications")


@router.post("/settings/notifications/test")
def test_notification(ctx: CtxDep) -> Response:
    """Sends to the configured addresses only, a few times per hour at most."""
    require_user(ctx)
    key = ("notification-test", "all")
    if ctx.services.limiter.retry_after(key) > 0:
        return _render(
            ctx,
            notify_error=ctx.t.gettext("Too many tests: wait a little before trying again."),
            status_code=429,
        )
    ctx.services.limiter.failure(key)
    return _render(ctx, notify_test=notifications.send_test(ctx.db, ctx.settings, ctx.vault))


@router.post("/settings/language")
def save_language(ctx: CtxDep) -> Response:
    require_user(ctx)
    lang = ctx.form.get("language")
    if lang in LANGUAGES:
        settings_store.set_value(ctx.db, LANGUAGE_SETTING, lang, actor=ctx.actor)
        ctx.db.commit()
    return ctx.redirect("/settings?msg=language#language")
