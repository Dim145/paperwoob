"""Per-request context shared by every page: database session, identity,
translator, CSRF token, and the rendering helpers.

Identity (ES-20):

* ``local`` mode: the session cookie designates a server-side session.
* ``proxy`` mode: the user name comes from ``PAPERWOOB_PROXY_USER_HEADER``,
  accepted only from a trusted proxy (ES-21); a server-side session is then
  bound to the browser like in local mode.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import quote

from fastapi import Request
from jinja2 import Environment
from sqlalchemy import Engine
from sqlalchemy.orm import Session
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from paperwoob import __version__, audit, settings_store
from paperwoob.auth import sessions, users
from paperwoob.auth.install import InstallToken
from paperwoob.auth.pending import TTLStore
from paperwoob.auth.ratelimit import RateLimiter, WindowLimiter
from paperwoob.config import AuthMode, Settings
from paperwoob.db.models import User, WebSession
from paperwoob.vault import Vault
from paperwoob.web import security
from paperwoob.web.forms import FormData, FormError, read_form
from paperwoob.web.i18n import LANGUAGES, Translator
from paperwoob.web.middleware import VIA_TRUSTED_PROXY_KEY
from paperwoob.web.workers import ModuleInfoCache

if TYPE_CHECKING:
    from paperwoob.interactions import InteractionBroker
    from paperwoob.notifications import Notifier
    from paperwoob.scheduler import Scheduler
    from paperwoob.sync.runner import SyncRunner

logger = logging.getLogger(__name__)

LANGUAGE_SETTING: Final = "ui_language"
SETUP_DONE_SETTING: Final = "setup_completed"


@dataclass(slots=True)
class Services:
    """Long-lived objects of the application (``app.state.services``)."""

    settings: Settings
    engine: Engine
    vault: Vault
    templates: Environment
    limiter: RateLimiter
    install_token: InstallToken
    #: Questions of interactive logins waiting for an answer (EF-51).
    interactions: InteractionBroker
    runner: SyncRunner | None = None
    scheduler: Scheduler | None = None
    notifier: Notifier | None = None
    #: Password accepted, TOTP pending (cookie ``paperwoob_login``).
    pending_logins: TTLStore[PendingLogin] = field(default_factory=lambda: TTLStore(300))
    #: Installation token accepted, administrator not created yet (EF-01).
    setup_grants: TTLStore[bool] = field(default_factory=lambda: TTLStore(3600))
    #: TOTP secret being enrolled: (session id hash, secret), by opaque form key.
    enrollments: TTLStore[tuple[str, str]] = field(default_factory=lambda: TTLStore(900))
    #: Account form in progress (secrets typed before a test), by opaque form key.
    drafts: TTLStore[Draft] = field(default_factory=lambda: TTLStore(900))
    modules: ModuleInfoCache = field(default_factory=ModuleInfoCache)
    #: ES-23: synchronisations and reads allowed to each API token.
    api_sync_budget: WindowLimiter = field(default_factory=lambda: WindowLimiter(10, 60))
    api_read_budget: WindowLimiter = field(default_factory=lambda: WindowLimiter(120, 60))
    #: ES-30: reading runs is audited once per token and per hour.
    api_use_audit: WindowLimiter = field(default_factory=lambda: WindowLimiter(1, 3600))


@dataclass(slots=True)
class Draft:
    session_hash: str
    module: str
    secrets: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class PendingLogin:
    user_id: int
    next: str
    attempts: int = 0


class Redirect(Exception):  # noqa: N818 - control flow
    def __init__(self, url: str) -> None:
        super().__init__(url)
        self.url = url


class Forbidden(Exception):  # noqa: N818 - control flow
    pass


def redirect_response(request: Request, url: str) -> Response:
    if request.headers.get("hx-request") == "true":
        # HTMX follows this header with a full page load.
        return Response(status_code=200, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


@dataclass(slots=True)
class Ctx:
    request: Request
    services: Services
    db: Session
    t: Translator
    user: User | None = None
    web_session: WebSession | None = None
    session_token: str | None = None
    pre_session: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ shortcuts

    @property
    def settings(self) -> Settings:
        return self.services.settings

    @property
    def vault(self) -> Vault:
        return self.services.vault

    @property
    def ip(self) -> str | None:
        return security.client_ip(self.request)

    @property
    def form(self) -> FormData:
        """The posted form (parsed by the CSRF guard); empty for GET requests."""
        value = getattr(self.request.state, "form", None)
        return value if isinstance(value, FormData) else FormData([])

    @property
    def me(self) -> User:
        """The logged-in user (after ``require_user``); never None."""
        if self.user is None:
            raise Redirect("/login")
        return self.user

    @property
    def my_session(self) -> WebSession:
        if self.web_session is None:
            raise Redirect("/login")
        return self.web_session

    @property
    def actor(self) -> str:
        return self.user.username if self.user else "anonymous"

    def audit(self, event: str, *, target: str | None = None, **details: Any) -> None:
        audit.record(
            self.db, event, actor=self.actor, target=target, ip=self.ip, details=details or None
        )

    # ------------------------------------------------------------------ cookies

    def set_cookie(self, base: str, value: str, *, max_age: int | None) -> None:
        cookie: SimpleCookie = SimpleCookie()
        name = security.cookie_name(self.request, base)
        cookie[name] = value
        morsel = cookie[name]
        morsel["path"] = "/"
        morsel["httponly"] = True
        morsel["samesite"] = "Strict"
        if security.is_https(self.request):
            morsel["secure"] = True
        if max_age is not None:
            morsel["max-age"] = str(max_age)
        # Request.state lives in the ASGI scope: PendingCookiesMiddleware reads it.
        self.request.scope.setdefault("state", {}).setdefault("pending_cookies", []).append(
            morsel.OutputString()
        )

    def clear_cookie(self, base: str) -> None:
        self.set_cookie(base, "", max_age=0)

    # ------------------------------------------------------------------ CSRF

    @property
    def csrf_binding(self) -> str | None:
        if self.session_token:
            return "s:" + self.session_token
        if self.pre_session:
            return "p:" + self.pre_session
        return None

    def csrf_token(self) -> str:
        if self.csrf_binding is None:
            # Anonymous page with a form: bind CSRF to a fresh pre-session cookie.
            self.pre_session = security.new_pre_session()
            self.set_cookie(
                security.PRE_SESSION_COOKIE,
                self.pre_session,
                max_age=security.pre_session_max_age(),
            )
        return security.csrf_token(self.vault, self.csrf_binding or "")

    # ------------------------------------------------------------------ sessions

    def start_session(self, user: User) -> None:
        """Log ``user`` in: a new session id every time (ES-22, no fixation)."""
        if self.web_session is not None:
            sessions.revoke(self.db, self.web_session.id_hash)
        token, row = sessions.create(
            self.db,
            user.id,
            ip=self.ip,
            user_agent=self.request.headers.get("user-agent"),
            max_age=self.settings.session_max_age,
        )
        self.user, self.web_session, self.session_token = user, row, token
        self.set_cookie(
            security.SESSION_COOKIE,
            token,
            max_age=int(self.settings.session_max_age.total_seconds()),
        )
        if self.pre_session:
            self.clear_cookie(security.PRE_SESSION_COOKIE)
            self.pre_session = None

    def end_session(self) -> None:
        if self.web_session is not None:
            sessions.revoke(self.db, self.web_session.id_hash)
        self.user = self.web_session = self.session_token = None
        self.clear_cookie(security.SESSION_COOKIE)

    # ------------------------------------------------------------------ rendering

    def render(self, template: str, status_code: int = 200, **values: Any) -> HTMLResponse:
        env = self.services.templates
        page = env.get_template(template)
        context = self.base_context()
        context.update(values)
        # The environment escapes everything (autoescape=True, see web/app.py).
        # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
        html = page.render(context)
        return HTMLResponse(html, status_code=status_code)

    def redirect(self, url: str) -> Response:
        return redirect_response(self.request, url)

    def base_context(self) -> dict[str, Any]:
        from paperwoob.web import layout  # noqa: PLC0415 - avoids an import cycle

        csrf = self.csrf_token()
        return {
            "ctx": self,
            "t": self.t,
            "_": self.t.gettext,
            "ngettext": self.t.ngettext,
            "lang": self.t.lang,
            "languages": LANGUAGES,
            "csrf_token": csrf,
            "csrf_field": security.CSRF_FIELD,
            "user": self.user,
            "version": __version__,
            "path": self.request.url.path,
            "now": datetime.now(UTC),
            "layout": layout.sidebar(self) if self.user else None,
            "message": self.request.query_params.get("msg", ""),
        }


# --------------------------------------------------------------------------- dependencies


def services(request: Request) -> Services:
    value = request.app.state.services
    if not isinstance(value, Services):
        raise TypeError("the application was not created by create_app")
    return value


def _cookie(request: Request, base: str) -> str | None:
    value = request.cookies.get(security.cookie_name(request, base))
    return value or None


def _load_identity(ctx: Ctx) -> None:
    request, settings = ctx.request, ctx.settings
    ctx.pre_session = _cookie(request, security.PRE_SESSION_COOKIE)
    token = _cookie(request, security.SESSION_COOKIE)
    row = sessions.lookup(ctx.db, token, idle_timeout=settings.session_idle_timeout)
    user = ctx.db.get(User, row.user_id) if row is not None else None
    if row is not None and user is not None:
        ctx.user, ctx.web_session, ctx.session_token = user, row, token
    if settings.auth_mode is AuthMode.PROXY:
        _proxy_identity(ctx)


def _proxy_identity(ctx: Ctx) -> None:
    """ES-21: the identity header only counts from a trusted proxy."""
    request, settings = ctx.request, ctx.settings
    name = request.headers.get(settings.proxy_user_header)
    if not request.scope.get(VIA_TRUSTED_PROXY_KEY):
        if name is not None:
            ctx.audit("auth.proxy_header_rejected", target=settings.proxy_user_header)
            ctx.db.commit()
            raise Forbidden
        ctx.user = ctx.web_session = ctx.session_token = None
        return
    if not name or not users.admin_exists(ctx.db):
        # EF-01: before setup, the installation token is required even here.
        ctx.user = ctx.web_session = ctx.session_token = None
        return
    try:
        user = users.proxy_user(ctx.db, name.strip())
    except users.UserError:
        raise Forbidden from None
    if ctx.user is None or ctx.user.id != user.id:
        ctx.start_session(user)
        ctx.audit("auth.login", target=user.username, method="proxy")
    ctx.db.commit()


def page_context(request: Request) -> Iterator[Ctx]:
    svc = services(request)
    with Session(svc.engine, expire_on_commit=False) as db:
        lang = settings_store.get(db, LANGUAGE_SETTING)
        ctx = Ctx(
            request=request,
            services=svc,
            db=db,
            t=Translator.for_language(lang, svc.settings.timezone),
        )
        _load_identity(ctx)
        db.commit()
        yield ctx


#: Reachable while a mandatory TOTP is not enabled yet.
_TOTP_ENROLMENT_PATHS: Final = frozenset({"/security/totp", "/setup/totp", "/logout"})


def setup_completed(ctx: Ctx) -> bool:
    return settings_store.get(ctx.db, SETUP_DONE_SETTING) == "1"


def require_user(ctx: Ctx) -> Ctx:
    if not users.admin_exists(ctx.db):
        raise Redirect("/setup")
    if ctx.user is None:
        target = ctx.request.url.path
        if ctx.request.url.query:
            target += "?" + ctx.request.url.query
        if ctx.request.method != "GET":
            target = "/"
        raise Redirect("/login?next=" + quote(security.safe_next(target), safe="/"))
    if (
        ctx.settings.require_totp
        and ctx.settings.auth_mode is AuthMode.LOCAL
        and not ctx.user.totp_enabled
        and ctx.request.url.path not in _TOTP_ENROLMENT_PATHS
    ):
        # ES-53: no page but the enrolment until TOTP is on (fresh setups,
        # and installations moved behind a reverse proxy).
        raise Redirect("/security/totp?required=1" if setup_completed(ctx) else "/setup/totp")
    return ctx


def require_reauth(ctx: Ctx, back: str) -> Ctx:
    """ES-24: sensitive actions need a re-authentication younger than 5 minutes.

    In proxy mode the proxy owns authentication, so there is nothing to ask."""
    require_user(ctx)
    if ctx.settings.auth_mode is AuthMode.PROXY:
        return ctx
    if ctx.web_session is None or not sessions.recently_reauthenticated(ctx.web_session):
        raise Redirect("/reauth?next=" + quote(security.safe_next(back), safe="/"))
    return ctx


# --------------------------------------------------------------------------- CSRF guard


#: Token-authenticated API (J5): no cookie, so no CSRF.
CSRF_EXEMPT_PREFIXES: Final = ("/api/",)


async def csrf_guard(request: Request) -> None:
    """ES-25, applied to every route: state-changing requests need our origin
    and a CSRF token bound to this browser's session or pre-session cookie."""
    if request.method in security.SAFE_METHODS:
        return
    if request.url.path.startswith(CSRF_EXEMPT_PREFIXES):
        return
    if not security.same_origin(request):
        raise CsrfFailure
    # Parsed here once for every handler (they read ``ctx.form``).
    try:
        form = await read_form(request)
    except FormError:
        raise CsrfFailure from None
    candidate = request.headers.get(security.CSRF_HEADER) or form.get(security.CSRF_FIELD) or None
    vault = services(request).vault
    bindings = [
        prefix + value
        for prefix, base in (("s:", security.SESSION_COOKIE), ("p:", security.PRE_SESSION_COOKIE))
        if (value := _cookie(request, base))
    ]
    if not any(security.csrf_valid(vault, binding, candidate) for binding in bindings):
        raise CsrfFailure


class CsrfFailure(Exception):  # noqa: N818 - control flow
    pass


# --------------------------------------------------------------------------- pending cookies


class PendingCookiesMiddleware:
    """Adds the cookies queued by :meth:`Ctx.set_cookie` to whatever response
    is sent, including redirects raised as exceptions."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        state = scope.setdefault("state", {})

        async def send_with_cookies(message: Message) -> None:
            if message["type"] == "http.response.start":
                pending = state.get("pending_cookies") or []
                headers = list(message.get("headers", []))
                headers += [(b"set-cookie", value.encode("latin-1")) for value in pending]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_cookies)
