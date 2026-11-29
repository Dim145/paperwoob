"""First-run wizard (EF-01, EF-02).

1. installation token (shown only in the container logs);
2. administrator account (local mode) — the proxy identity in proxy mode;
3. optional TOTP (mandatory with ``PAPERWOOB_REQUIRE_TOTP``);
4. Paperless URL and token, tested, with the token's rights checked (ES-31);
5. invitation to add the first account.
"""

from __future__ import annotations

import math
from typing import Annotated, Final

from fastapi import APIRouter, Depends
from starlette.responses import Response

from paperwoob import settings_store
from paperwoob.auth import passwords, users
from paperwoob.config import AuthMode
from paperwoob.messages import N_
from paperwoob.paperless import configure
from paperwoob.paperless.target import env_locked
from paperwoob.web import security
from paperwoob.web.context import (
    SETUP_DONE_SETTING,
    Ctx,
    Redirect,
    page_context,
    require_user,
)
from paperwoob.web.routes.security_pages import totp_enrollment_context

router = APIRouter(prefix="/setup")
CtxDep = Annotated[Ctx, Depends(page_context)]

GRANT_COOKIE: Final = "paperwoob_setup"

STEPS: Final = ("token", "admin", "totp", "paperless", "done")


def weakness_messages(ctx: Ctx, problems: list[passwords.Weakness]) -> list[str]:
    _ = ctx.t.gettext
    texts = {
        passwords.Weakness.TOO_SHORT: _(
            "Use at least {count} characters.", count=passwords.MIN_LENGTH
        ),
        passwords.Weakness.TOO_LONG: _("This password is too long."),
        passwords.Weakness.COMMON: _(
            "This password is too common or too easy to guess. A sentence of several words "
            "is a good choice."
        ),
        passwords.Weakness.REPETITIVE: _("This password is too repetitive."),
        passwords.Weakness.CONTAINS_USERNAME: _(
            "The password must not contain the user name or the word paperwoob."
        ),
    }
    return [texts[p] for p in problems]


def _grant(ctx: Ctx) -> str | None:
    key = ctx.request.cookies.get(security.cookie_name(ctx.request, GRANT_COOKIE))
    return key if ctx.services.setup_grants.get(key) else None


def _steps(current: str) -> list[tuple[str, str]]:
    labels = {
        "token": N_("Installation token"),
        "admin": N_("Administrator"),
        "totp": N_("Two-factor authentication"),
        "paperless": N_("Paperless"),
        "done": N_("First account"),
    }
    index = STEPS.index(current)
    return [
        (labels[s], "done" if i < index else "current" if i == index else "todo")
        for i, s in enumerate(STEPS)
    ]


def _require_setup_user(ctx: Ctx) -> None:
    """Steps after the administrator exists: logged in, setup not finished."""
    require_user(ctx)
    if settings_store.get(ctx.db, SETUP_DONE_SETTING) == "1":
        raise Redirect("/")


# --------------------------------------------------------------------------- 1. token


@router.get("")
def start(ctx: CtxDep) -> Response:
    if users.admin_exists(ctx.db):
        if ctx.user is not None and settings_store.get(ctx.db, SETUP_DONE_SETTING) != "1":
            return ctx.redirect("/setup/totp")
        return ctx.redirect("/login")
    if _grant(ctx):
        return ctx.redirect("/setup/admin")
    ctx.services.install_token.ensure()
    return ctx.render("setup/token.html", steps=_steps("token"), error="")


@router.post("")
def submit_token(ctx: CtxDep) -> Response:
    if users.admin_exists(ctx.db):
        return ctx.redirect("/login")
    limiter = ctx.services.limiter
    keys = (("install", ctx.ip or "?"),)
    wait = limiter.retry_after(*keys)
    if wait > 0:
        message = ctx.t.gettext(
            "Too many attempts. Try again in {seconds} s.", seconds=max(1, math.ceil(wait))
        )
        return ctx.render("setup/token.html", status_code=429, steps=_steps("token"), error=message)
    if not ctx.services.install_token.consume(ctx.form.get("token")):
        limiter.failure(*keys)
        ctx.audit("setup.token_rejected")
        ctx.db.commit()
        return ctx.render(
            "setup/token.html",
            status_code=401,
            steps=_steps("token"),
            error=ctx.t.gettext(
                "This token is not valid. Copy it again from the container logs: it is valid "
                "for one hour and can be used once."
            ),
        )
    limiter.success(*keys)
    key = ctx.services.setup_grants.put(True)
    ctx.set_cookie(GRANT_COOKIE, key, max_age=3600)
    ctx.audit("setup.token_accepted")
    ctx.db.commit()
    return ctx.redirect("/setup/admin")


# --------------------------------------------------------------------------- 2. administrator


@router.get("/admin")
def admin_page(ctx: CtxDep) -> Response:
    if users.admin_exists(ctx.db):
        return ctx.redirect("/setup")
    if not _grant(ctx):
        return ctx.redirect("/setup")
    proxy = ctx.settings.auth_mode is AuthMode.PROXY
    proxy_name = ctx.request.headers.get(ctx.settings.proxy_user_header) if proxy else None
    return ctx.render(
        "setup/admin.html",
        steps=_steps("admin"),
        errors=[],
        username="admin",
        proxy=proxy,
        proxy_name=proxy_name if ctx.request.scope.get("paperwoob.via_trusted_proxy") else None,
        min_length=passwords.MIN_LENGTH,
    )


@router.post("/admin")
def admin_submit(ctx: CtxDep) -> Response:
    if users.admin_exists(ctx.db):
        return ctx.redirect("/setup")
    key = _grant(ctx)
    if not key:
        return ctx.redirect("/setup")
    form = ctx.form
    if ctx.settings.auth_mode is AuthMode.PROXY:
        name = ctx.request.headers.get(ctx.settings.proxy_user_header)
        if not name or not ctx.request.scope.get("paperwoob.via_trusted_proxy"):
            return ctx.redirect("/setup/admin")
        user = users.proxy_user(ctx.db, name)
    else:
        username = form.get("username").strip()
        password, confirm = form.get("password"), form.get("confirm")
        errors: list[str] = []
        try:
            username = users.validate_username(username)
        except users.UserError:
            errors.append(
                ctx.t.gettext(
                    "The user name may contain letters, digits and . _ @ - (150 at most)."
                )
            )
        errors += weakness_messages(ctx, passwords.weaknesses(password, username))
        if password != confirm:
            errors.append(ctx.t.gettext("The two passwords are different."))
        if errors:
            return ctx.render(
                "setup/admin.html",
                status_code=400,
                steps=_steps("admin"),
                errors=errors,
                username=username,
                proxy=False,
                proxy_name=None,
                min_length=passwords.MIN_LENGTH,
            )
        user = users.create_admin(ctx.db, username, password)
    ctx.services.setup_grants.pop(key)
    ctx.services.install_token.discard()
    ctx.clear_cookie(GRANT_COOKIE)
    ctx.start_session(user)
    ctx.audit("auth.admin_created", target=user.username)
    ctx.db.commit()
    if ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect("/setup/paperless")
    return ctx.redirect("/setup/totp")


# --------------------------------------------------------------------------- 3. TOTP


@router.get("/totp")
def totp_page(ctx: CtxDep) -> Response:
    _require_setup_user(ctx)
    if ctx.me.totp_enabled or ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect("/setup/paperless")
    return ctx.render(
        "setup/totp.html",
        steps=_steps("totp"),
        required=ctx.settings.require_totp,
        error="",
        codes=None,
        **totp_enrollment_context(ctx),
    )


@router.post("/totp")
def totp_submit(ctx: CtxDep) -> Response:
    _require_setup_user(ctx)
    from paperwoob.web.routes.security_pages import enable_totp_from_form  # noqa: PLC0415

    codes, error = enable_totp_from_form(ctx)
    if codes is None:
        return ctx.render(
            "setup/totp.html",
            status_code=400,
            steps=_steps("totp"),
            required=ctx.settings.require_totp,
            error=error,
            codes=None,
            **totp_enrollment_context(ctx),
        )
    return ctx.render(
        "setup/totp.html",
        steps=_steps("totp"),
        required=ctx.settings.require_totp,
        error="",
        codes=codes,
        enrollment_key="",
        enrollment=None,
    )


# --------------------------------------------------------------------------- 4. Paperless


def _paperless_values(ctx: Ctx) -> dict[str, str]:
    return {
        "url": ctx.settings.paperless_url
        or settings_store.get(ctx.db, settings_store.PAPERLESS_URL)
        or "",
        "public_url": settings_store.get(ctx.db, settings_store.PAPERLESS_PUBLIC_URL) or "",
    }


@router.get("/paperless")
def paperless_page(ctx: CtxDep) -> Response:
    _require_setup_user(ctx)
    if (
        ctx.settings.require_totp
        and ctx.user is not None
        and not ctx.user.totp_enabled
        and ctx.settings.auth_mode is AuthMode.LOCAL
    ):
        return ctx.redirect("/setup/totp")
    return ctx.render(
        "setup/paperless.html",
        steps=_steps("paperless"),
        locked=env_locked(ctx.settings),
        values=_paperless_values(ctx),
        error="",
        outcome=None,
    )


@router.post("/paperless")
def paperless_submit(ctx: CtxDep) -> Response:
    _require_setup_user(ctx)
    form = ctx.form
    error = ""
    outcome = None
    locked = env_locked(ctx.settings)
    try:
        if not (locked["url"] and locked["token"]):
            configure.save(
                ctx.db,
                ctx.vault,
                ctx.settings,
                url=form.get("url"),
                public_url=form.get("public_url"),
                token=form.get("token"),
                actor=ctx.actor,
            )
        outcome = configure.check(ctx.db, ctx.vault, ctx.settings)
        ctx.db.commit()
    except configure.ConfigureError as exc:
        ctx.db.rollback()
        error = ctx.t.gettext(str(exc))
    values = (
        _paperless_values(ctx)
        if not error
        else {"url": form.get("url"), "public_url": form.get("public_url")}
    )
    return ctx.render(
        "setup/paperless.html",
        status_code=400 if error else 200,
        steps=_steps("paperless"),
        locked=locked,
        values=values,
        error=error,
        outcome=outcome,
    )


# --------------------------------------------------------------------------- 5. done


@router.get("/done")
def done_page(ctx: CtxDep) -> Response:
    require_user(ctx)
    if settings_store.get(ctx.db, SETUP_DONE_SETTING) != "1":
        settings_store.set_value(ctx.db, SETUP_DONE_SETTING, "1", actor=ctx.actor)
        ctx.db.commit()
    return ctx.render("setup/done.html", steps=_steps("done"))
