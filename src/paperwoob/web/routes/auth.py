"""Login, second factor, logout and re-authentication (ES-20, ES-22..24)."""

from __future__ import annotations

import math
from typing import Annotated, Final

from fastapi import APIRouter, Depends
from starlette.responses import Response

from paperwoob.auth import sessions, users
from paperwoob.config import AuthMode
from paperwoob.db.models import User
from paperwoob.web import security
from paperwoob.web.context import Ctx, PendingLogin, page_context, require_user

router = APIRouter()
CtxDep = Annotated[Ctx, Depends(page_context)]

LOGIN_COOKIE: Final = "paperwoob_login"
_MAX_TOTP_ATTEMPTS: Final = 5


def _blocked_message(ctx: Ctx, seconds: float) -> str:
    return ctx.t.gettext(
        "Too many attempts. Try again in {seconds} s.", seconds=max(1, math.ceil(seconds))
    )


def _after_login(ctx: Ctx, next_url: str) -> str:
    """Where to go once logged in: TOTP enrolment first when it is mandatory."""
    user = ctx.user
    if ctx.settings.require_totp and user is not None and not user.totp_enabled:
        return "/security/totp?required=1"
    return security.safe_next(next_url)


# --------------------------------------------------------------------------- login


@router.get("/login")
def login_page(ctx: CtxDep, next: str = "/") -> Response:
    if not users.admin_exists(ctx.db):
        return ctx.redirect("/setup")
    if ctx.user is not None:
        return ctx.redirect(security.safe_next(next))
    return ctx.render(
        "auth/login.html",
        next=security.safe_next(next),
        proxy=ctx.settings.auth_mode is AuthMode.PROXY,
        error="",
        username="",
    )


@router.post("/login")
def login(ctx: CtxDep) -> Response:
    # Synchronous handler: argon2 runs in the thread pool, not the event loop.
    form = ctx.form
    username = form.get("username").strip()[:150]
    password = form.get("password")
    next_url = security.safe_next(form.get("next", "/"))
    if ctx.settings.auth_mode is AuthMode.PROXY or not users.admin_exists(ctx.db):
        return ctx.redirect("/login")
    limiter = ctx.services.limiter
    keys = (("login-ip", ctx.ip or "?"), ("login-user", username.lower()))
    wait = limiter.retry_after(*keys)

    def fail(message: str) -> Response:
        return ctx.render(
            "auth/login.html",
            status_code=401,
            next=next_url,
            proxy=False,
            error=message,
            username=username,
        )

    if wait > 0:
        return fail(_blocked_message(ctx, wait))
    user = users.by_username(ctx.db, username) if username else None
    valid = users.check_password(user, password)
    if user is None or not valid:
        limiter.failure(*keys)
        if user is not None:
            users.record_login(user, success=False)
        ctx.audit("auth.login_failed", target=username or None, reason="password")
        ctx.db.commit()
        # ES-23: the same message whatever was wrong.
        return fail(ctx.t.gettext("Incorrect user name or password."))
    limiter.success(keys[1])
    if user.totp_enabled:
        key = ctx.services.pending_logins.put(PendingLogin(user.id, next_url))
        ctx.set_cookie(LOGIN_COOKIE, key, max_age=300)
        ctx.db.commit()
        return ctx.redirect("/login/totp")
    users.record_login(user, success=True)
    ctx.start_session(user)
    ctx.audit("auth.login", target=user.username, method="password")
    ctx.db.commit()
    return ctx.redirect(_after_login(ctx, next_url))


# --------------------------------------------------------------------------- second factor


def _pending(ctx: Ctx) -> tuple[str | None, PendingLogin | None]:
    key = ctx.request.cookies.get(security.cookie_name(ctx.request, LOGIN_COOKIE))
    return key, ctx.services.pending_logins.get(key)


@router.get("/login/totp")
def totp_page(ctx: CtxDep) -> Response:
    _key, pending = _pending(ctx)
    if pending is None:
        return ctx.redirect("/login")
    return ctx.render("auth/totp.html", error="")


@router.post("/login/totp")
def totp_submit(ctx: CtxDep) -> Response:
    form = ctx.form
    key, pending = _pending(ctx)
    if pending is None:
        return ctx.redirect("/login")
    limiter = ctx.services.limiter
    keys = (("totp-ip", ctx.ip or "?"), ("totp-user", str(pending.user_id)))
    wait = limiter.retry_after(*keys)
    if wait > 0:
        return ctx.render("auth/totp.html", status_code=429, error=_blocked_message(ctx, wait))
    user = ctx.db.get(User, pending.user_id)
    code = form.get("code").strip()[:64]
    if user is None or not code or not users.verify_second_factor(user, ctx.vault, code):
        limiter.failure(*keys)
        pending.attempts += 1
        if user is not None:
            users.record_login(user, success=False)
        ctx.audit("auth.login_failed", target=user.username if user else None, reason="totp")
        ctx.db.commit()
        if pending.attempts >= _MAX_TOTP_ATTEMPTS:
            ctx.services.pending_logins.pop(key)
            ctx.clear_cookie(LOGIN_COOKIE)
            return ctx.redirect("/login")
        return ctx.render("auth/totp.html", status_code=401, error=ctx.t.gettext("Incorrect code."))
    limiter.success(keys[1])
    ctx.services.pending_logins.pop(key)
    ctx.clear_cookie(LOGIN_COOKIE)
    users.record_login(user, success=True)
    ctx.start_session(user)
    ctx.audit("auth.login", target=user.username, method="password+totp")
    ctx.db.commit()
    return ctx.redirect(_after_login(ctx, pending.next))


# --------------------------------------------------------------------------- logout


@router.post("/logout")
def logout(ctx: CtxDep) -> Response:
    if ctx.user is not None:
        ctx.audit("auth.logout", target=ctx.user.username)
    ctx.end_session()
    ctx.db.commit()
    return ctx.redirect("/login")


# --------------------------------------------------------------------------- re-authentication


@router.get("/reauth")
def reauth_page(ctx: CtxDep, next: str = "/") -> Response:
    require_user(ctx)
    if ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect(security.safe_next(next))
    return ctx.render("auth/reauth.html", next=security.safe_next(next), error="")


@router.post("/reauth")
def reauth_submit(ctx: CtxDep) -> Response:
    require_user(ctx)
    form = ctx.form
    next_url = security.safe_next(form.get("next", "/"))
    user, row = ctx.me, ctx.my_session
    limiter = ctx.services.limiter
    keys = (("reauth", row.id_hash),)
    wait = limiter.retry_after(*keys)
    if wait > 0:
        return ctx.render(
            "auth/reauth.html", status_code=429, next=next_url, error=_blocked_message(ctx, wait)
        )
    ok = users.check_password(user, form.get("password"))
    if ok and user.totp_enabled:
        ok = users.verify_second_factor(user, ctx.vault, form.get("code").strip()[:64])
    if not ok:
        limiter.failure(*keys)
        ctx.audit("auth.reauth_failed", target=user.username)
        ctx.db.commit()
        return ctx.render(
            "auth/reauth.html",
            status_code=401,
            next=next_url,
            error=ctx.t.gettext("Incorrect password or code."),
        )
    limiter.success(*keys)
    sessions.mark_reauthenticated(row)
    ctx.audit("auth.reauth", target=user.username)
    ctx.db.commit()
    return ctx.redirect(next_url)
