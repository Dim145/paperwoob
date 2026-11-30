"""Security page (EF-66): password, TOTP and recovery codes, sessions, audit
log, isolation level and configuration warnings."""

from __future__ import annotations

from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from starlette.responses import Response

from paperwoob import api_tokens, settings_store
from paperwoob.auth import passwords, sessions, users
from paperwoob.config import AuthMode, SandboxMode
from paperwoob.db.models import AuditLog
from paperwoob.hardening import is_linux
from paperwoob.messages import N_
from paperwoob.paperless.configure import ADMIN_TOKEN_ALERT
from paperwoob.sandbox.landlock import abi_version
from paperwoob.web import security
from paperwoob.web.context import Ctx, page_context, require_reauth, require_user

router = APIRouter(prefix="/security")
CtxDep = Annotated[Ctx, Depends(page_context)]

AUDIT_PAGE_SIZE: Final = 50

MESSAGES: Final = {
    "password_changed": N_("Password changed. Your other sessions were closed."),
    "totp_disabled": N_("Two-factor authentication disabled."),
    "totp_required": N_("Two-factor authentication is required on this instance."),
    "session_revoked": N_("Session revoked."),
    "token_revoked": N_("Token revoked."),
}

#: Audit events shown with a readable name; others are shown as recorded.
AUDIT_EVENTS: Final = {
    "auth.login": N_("Successful login"),
    "auth.login_failed": N_("Failed login"),
    "auth.logout": N_("Logout"),
    "auth.reauth": N_("Re-authentication"),
    "auth.reauth_failed": N_("Failed re-authentication"),
    "auth.admin_created": N_("Administrator created"),
    "setup.token_accepted": N_("Installation token accepted"),
    "setup.token_rejected": N_("Installation token rejected"),
    "auth.password_changed": N_("Password changed"),
    "auth.totp_enabled": N_("Two-factor authentication enabled"),
    "auth.totp_disabled": N_("Two-factor authentication disabled"),
    "auth.recovery_codes_regenerated": N_("Recovery codes regenerated"),
    "auth.session_revoked": N_("Session revoked"),
    "auth.proxy_header_rejected": N_("Identity header from an untrusted address"),
    "settings.changed": N_("Setting changed"),
    "account.created": N_("Account created"),
    "account.updated": N_("Account updated"),
    "account.deleted": N_("Account deleted"),
    "account.secret_changed": N_("Account secret changed"),
    "account.session_forgotten": N_("Account session forgotten"),
    "key.rotated": N_("Encryption key rotated"),
    "document.retry": N_("Document retried"),
    "document.ignore": N_("Document ignored"),
    "settings.secret_changed": N_("Secret setting changed"),
    "api.token_created": N_("API token created"),
    "api.token_revoked": N_("API token revoked"),
    "api.sync": N_("Synchronisation started through the API"),
    "api.auth_failed": N_("API token refused"),
    "api.token_used": N_("API token used"),
}


# --------------------------------------------------------------------------- TOTP helpers


def totp_enrollment_context(ctx: Ctx) -> dict[str, Any]:
    """A new secret kept server-side for 15 minutes, referenced by an opaque key."""
    from paperwoob.auth import totp  # noqa: PLC0415

    secret = totp.new_secret()
    key = ctx.services.enrollments.put((ctx.my_session.id_hash, secret))
    return {"enrollment_key": key, "enrollment": users.enrollment(secret, ctx.me.username)}


def enable_totp_from_form(ctx: Ctx) -> tuple[list[str] | None, str]:
    """Returns (recovery codes, "") on success, (None, error message) otherwise."""
    user, row = ctx.me, ctx.my_session
    stored = ctx.services.enrollments.get(ctx.form.get("enrollment"))
    if stored is None or stored[0] != row.id_hash:
        return None, ctx.t.gettext("This page has expired: scan the new code and try again.")
    limiter = ctx.services.limiter
    keys = (("totp-enroll", row.id_hash),)
    if limiter.retry_after(*keys) > 0:
        return None, ctx.t.gettext("Too many attempts. Try again in a moment.")
    codes = users.enable_totp(user, ctx.vault, stored[1], ctx.form.get("code"))
    if codes is None:
        limiter.failure(*keys)
        return None, ctx.t.gettext(
            "Incorrect code. Check the time of your phone and enter the current code."
        )
    limiter.success(*keys)
    ctx.services.enrollments.pop(ctx.form.get("enrollment"))
    ctx.audit("auth.totp_enabled", target=user.username)
    ctx.db.commit()
    return codes, ""


# --------------------------------------------------------------------------- overview


def _isolation(ctx: Ctx) -> dict[str, Any]:
    abi = abi_version() if is_linux() else 0
    return {"abi": abi, "mode": ctx.settings.worker_sandbox.value, "linux": is_linux()}


def _warnings(ctx: Ctx) -> list[str]:
    _ = ctx.t.gettext
    settings = ctx.settings
    warnings = []
    host = (ctx.request.headers.get("host") or "").split(":")[0]
    if not security.is_https(ctx.request) and host not in {"localhost", "127.0.0.1", "[::1]"}:
        warnings.append(
            _(
                "The interface is used without HTTPS: passwords and session cookies cross "
                "the network in clear. Put paperwoob behind a reverse proxy with TLS."
            )
        )
    if settings.allow_unsigned_repositories:
        warnings.append(_("Unsigned local module directories are allowed."))
    if settings.allow_custom_repositories:
        warnings.append(_("Third-party module repositories are allowed."))
    if settings.worker_sandbox is SandboxMode.OFF:
        warnings.append(_("Module isolation is disabled (PAPERWOOB_WORKER_SANDBOX=off)."))
    if settings_store.get_alert(ctx.db, ADMIN_TOKEN_ALERT):
        warnings.append(
            _(
                "The Paperless token has administration rights: create a dedicated user "
                "with minimal permissions."
            )
        )
    return warnings


@router.get("")
def overview(ctx: CtxDep) -> Response:
    require_user(ctx)
    user = ctx.me
    events = ctx.db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(6)).all()
    return ctx.render(
        "security/index.html",
        proxy=ctx.settings.auth_mode is AuthMode.PROXY,
        require_totp=ctx.settings.require_totp,
        sessions=sessions.for_user(ctx.db, user.id),
        current_session=ctx.web_session.id_hash if ctx.web_session else "",
        recovery_left=len(user.recovery_codes_hash or []),
        events=events,
        audit_events=AUDIT_EVENTS,
        isolation=_isolation(ctx),
        warnings=_warnings(ctx),
        trusted_proxies=[str(n) for n in ctx.settings.trusted_proxies],
        tokens=api_tokens.listing(ctx.db),
        messages=MESSAGES,
    )


# --------------------------------------------------------------------------- password


@router.get("/password")
def password_page(ctx: CtxDep) -> Response:
    require_user(ctx)
    if ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect("/security")
    return ctx.render("security/password.html", errors=[], min_length=passwords.MIN_LENGTH)


@router.post("/password")
def password_submit(ctx: CtxDep) -> Response:
    require_user(ctx)
    user = ctx.me
    if ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect("/security")
    from paperwoob.web.routes.setup import weakness_messages  # noqa: PLC0415

    form = ctx.form
    new, confirm = form.get("new"), form.get("confirm")
    limiter = ctx.services.limiter
    keys = (("password-change", str(user.id)),)
    errors: list[str] = []
    if limiter.retry_after(*keys) > 0:
        errors.append(ctx.t.gettext("Too many attempts. Try again in a moment."))
    elif not users.check_password(user, form.get("current")):
        limiter.failure(*keys)
        errors.append(ctx.t.gettext("The current password is incorrect."))
    else:
        errors += weakness_messages(ctx, passwords.weaknesses(new, user.username))
        if new != confirm:
            errors.append(ctx.t.gettext("The two passwords are different."))
    if errors:
        ctx.db.commit()
        return ctx.render(
            "security/password.html",
            status_code=400,
            errors=errors,
            min_length=passwords.MIN_LENGTH,
        )
    limiter.success(*keys)
    users.change_password(user, form.get("current"), new)
    revoked = sessions.revoke_others(
        ctx.db, user.id, ctx.web_session.id_hash if ctx.web_session else None
    )
    ctx.audit("auth.password_changed", target=user.username, other_sessions_revoked=revoked)
    ctx.db.commit()
    return ctx.redirect("/security?msg=password_changed")


# --------------------------------------------------------------------------- TOTP


@router.get("/totp")
def totp_page(ctx: CtxDep, required: str = "") -> Response:
    require_user(ctx)
    if ctx.me.totp_enabled or ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx.redirect("/security")
    return ctx.render(
        "security/totp.html",
        required=bool(required) or ctx.settings.require_totp,
        error="",
        codes=None,
        **totp_enrollment_context(ctx),
    )


@router.post("/totp")
def totp_submit(ctx: CtxDep) -> Response:
    require_user(ctx)
    codes, error = enable_totp_from_form(ctx)
    if codes is None:
        return ctx.render(
            "security/totp.html",
            status_code=400,
            required=ctx.settings.require_totp,
            error=error,
            codes=None,
            **totp_enrollment_context(ctx),
        )
    return ctx.render("security/codes.html", codes=codes)


@router.post("/totp/disable")
def totp_disable(ctx: CtxDep) -> Response:
    require_reauth(ctx, "/security")
    user = ctx.me
    if ctx.settings.require_totp:
        return ctx.redirect("/security?msg=totp_required")
    users.disable_totp(user)
    ctx.audit("auth.totp_disabled", target=user.username)
    ctx.db.commit()
    return ctx.redirect("/security?msg=totp_disabled")


@router.post("/recovery-codes")
def recovery_codes(ctx: CtxDep) -> Response:
    require_reauth(ctx, "/security")
    user = ctx.me
    if not user.totp_enabled:
        return ctx.redirect("/security")
    codes = users.regenerate_recovery_codes(user)
    ctx.audit("auth.recovery_codes_regenerated", target=user.username)
    ctx.db.commit()
    return ctx.render("security/codes.html", codes=codes)


# --------------------------------------------------------------------------- sessions


@router.post("/sessions/revoke")
def revoke_session(ctx: CtxDep) -> Response:
    require_user(ctx)
    user = ctx.me
    target = ctx.form.get("session")
    mine = {row.id_hash for row in sessions.for_user(ctx.db, user.id)}
    if target in mine:
        sessions.revoke(ctx.db, target)
        ctx.audit("auth.session_revoked", target=user.username)
        ctx.db.commit()
        if ctx.web_session is not None and target == ctx.web_session.id_hash:
            ctx.end_session()
            return ctx.redirect("/login")
    return ctx.redirect("/security?msg=session_revoked")


# --------------------------------------------------------------------------- API tokens (ES-04)


@router.post("/tokens")
def create_token(ctx: CtxDep) -> Response:
    """ES-24: needs a recent re-authentication; the token is shown once."""
    require_reauth(ctx, "/security")
    try:
        row, token = api_tokens.create(ctx.db, ctx.form.get("name")[:500], actor=ctx.actor)
    except api_tokens.TokenError:
        ctx.db.rollback()
        return ctx.redirect("/security#tokens")
    ctx.db.commit()
    return ctx.render("security/token.html", name=row.name, token=token)


@router.post("/tokens/{token_id}/revoke")
def revoke_token(ctx: CtxDep, token_id: int) -> Response:
    """ES-24: needs a recent re-authentication."""
    require_reauth(ctx, "/security")
    if api_tokens.revoke(ctx.db, token_id, actor=ctx.actor):
        ctx.db.commit()
    return ctx.redirect("/security?msg=token_revoked#tokens")


# --------------------------------------------------------------------------- audit log


@router.get("/audit")
def audit_log(ctx: CtxDep, page: int = 1) -> Response:
    require_user(ctx)
    total = int(ctx.db.scalar(select(func.count()).select_from(AuditLog)) or 0)
    pages = max(1, -(-total // AUDIT_PAGE_SIZE))
    page = min(max(page, 1), pages)
    events = ctx.db.scalars(
        select(AuditLog)
        .order_by(AuditLog.id.desc())
        .offset((page - 1) * AUDIT_PAGE_SIZE)
        .limit(AUDIT_PAGE_SIZE)
    ).all()
    return ctx.render(
        "security/audit.html", events=events, audit_events=AUDIT_EVENTS, page=page, pages=pages
    )
