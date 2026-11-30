"""FastAPI application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from fastapi import Depends, FastAPI, Request
from fastapi.responses import PlainTextResponse
from jinja2 import Environment, PackageLoader, StrictUndefined
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse, Response
from starlette.staticfiles import StaticFiles
from starlette.types import Scope

from paperwoob import __version__
from paperwoob.auth import users
from paperwoob.auth.install import InstallToken
from paperwoob.auth.ratelimit import RateLimiter
from paperwoob.config import Settings
from paperwoob.interactions import InteractionBroker
from paperwoob.messages import N_
from paperwoob.sync import batch
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault
from paperwoob.web import ui
from paperwoob.web.context import (
    CsrfFailure,
    Forbidden,
    PendingCookiesMiddleware,
    Redirect,
    Services,
    csrf_guard,
    redirect_response,
)
from paperwoob.web.i18n import Translator
from paperwoob.web.middleware import (
    ForwardedMiddleware,
    HostCheckMiddleware,
    SecurityHeadersMiddleware,
)
from paperwoob.worker.client import registry as worker_registry

logger = logging.getLogger(__name__)

STATIC_DIR: Final = Path(__file__).parent / "static"
#: Static URLs carry the version (``?v=``), so they can be cached for a while.
_STATIC_CACHE: Final = "public, max-age=604800"


class CachedStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        if response.status_code == 200:
            response.headers["cache-control"] = _STATIC_CACHE
        return response


def build_templates() -> Environment:
    # autoescape=True below: every value is escaped (ES-28).
    # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
    env = Environment(
        loader=PackageLoader("paperwoob.web", "templates"),
        # ES-28: escaping everywhere; no template ever uses the ``safe`` filter.
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        auto_reload=False,
    )
    env.globals.update(ui.GLOBALS)
    env.filters.update(ui.FILTERS)
    return env


def create_app(
    settings: Settings,
    engine: Engine,
    *,
    vault: Vault | None = None,
    runner: SyncRunner | None = None,
    limiter: RateLimiter | None = None,
    schedule: bool = False,
) -> FastAPI:
    vault = vault or Vault(settings.secret_keys)
    services = Services(
        settings=settings,
        engine=engine,
        vault=vault,
        templates=build_templates(),
        limiter=limiter or RateLimiter(),
        install_token=InstallToken(),
        interactions=InteractionBroker(engine),
        runner=runner,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        with Session(engine) as session:
            if not users.admin_exists(session):
                services.install_token.ensure()  # EF-01: logged at start-up
        services.interactions.clear_stale()
        if schedule:
            # The server's queue is gone with the previous process (EF-81).
            stale = datetime.now(UTC) - 2 * settings.worker_timeout - timedelta(minutes=1)
            closed = batch.abandon_unfinished(engine, stale)
            if closed:
                logger.info("closed %d run(s) left unfinished by the previous process", closed)
        if services.runner is None:
            services.runner = SyncRunner(settings, engine, vault)
        if schedule:
            from paperwoob.notifications import Notifier  # noqa: PLC0415
            from paperwoob.scheduler import Scheduler  # noqa: PLC0415

            services.notifier = Notifier(settings, engine, vault)
            services.runner.after_run = services.notifier.check
            services.scheduler = Scheduler(
                settings, engine, vault, services.runner, notifier=services.notifier
            )
            services.scheduler.start()
        yield
        # Runs waiting for an answer end at once, so the process can exit.
        services.interactions.cancel_all()
        if services.scheduler is not None:
            services.scheduler.shutdown()
        if services.notifier is not None:
            services.notifier.shutdown()
        services.runner.shutdown()
        # CT-10: on SIGTERM, stop the workers before the process exits.
        stopped = worker_registry.terminate_all()
        if stopped:
            logger.info("stopped %d running worker(s)", stopped)

    app = FastAPI(
        lifespan=lifespan,
        title="paperwoob",
        version=__version__,
        # No public schema or interactive docs: less surface, nothing to leak.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        dependencies=[Depends(csrf_guard)],
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.services = services

    @app.get("/healthz", response_class=PlainTextResponse, include_in_schema=False)
    def healthz() -> PlainTextResponse:
        """EF-80: unauthenticated, reveals nothing but ok/unavailable."""
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            logger.exception("health check: database unavailable")
            return PlainTextResponse("unavailable", status_code=503)
        return PlainTextResponse("ok")

    app.mount("/static", CachedStaticFiles(directory=STATIC_DIR), name="static")

    from paperwoob.web.routes import ROUTERS  # noqa: PLC0415 - after the app exists

    for router in ROUTERS:
        app.include_router(router)

    _install_error_handlers(app, services)

    # Starlette wraps in reverse order: the last added runs first.
    app.add_middleware(PendingCookiesMiddleware)
    app.add_middleware(HostCheckMiddleware, allowed_hosts=settings.allowed_hosts)
    # Outside the host check so that even a rejected Host gets the headers.
    app.add_middleware(SecurityHeadersMiddleware)
    # Outermost: decides the scheme (HSTS, cookies) and the client address.
    app.add_middleware(ForwardedMiddleware, trusted=settings.trusted_proxies)
    return app


def _error_page(services: Services, request: Request, status: int, message: str) -> Response:
    translator = Translator.for_language(None, services.settings.timezone)
    page = services.templates.get_template("error.html")
    # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
    body = page.render(
        _=translator.gettext,
        lang=translator.lang,
        status=status,
        message=message,
        version=__version__,
    )
    return Response(body, status_code=status, media_type="text/html; charset=utf-8")


def _install_error_handlers(app: FastAPI, services: Services) -> None:
    @app.exception_handler(Redirect)
    async def on_redirect(request: Request, exc: Redirect) -> Response:
        return redirect_response(request, exc.url)

    @app.exception_handler(Forbidden)
    async def on_forbidden(request: Request, _exc: Forbidden) -> Response:
        return _error_page(services, request, 403, N_("Access denied."))

    @app.exception_handler(CsrfFailure)
    async def on_csrf(request: Request, _exc: CsrfFailure) -> Response:
        return _error_page(
            services,
            request,
            403,
            N_(
                "This form has expired or did not come from paperwoob. Go back, reload the "
                "page and try again."
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def on_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if request.url.path.startswith("/api/"):
            error = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
            return JSONResponse({"error": error}, status_code=exc.status_code)
        messages = {404: N_("Page not found."), 405: N_("Method not allowed.")}
        message = messages.get(exc.status_code, N_("The request could not be processed."))
        return _error_page(services, request, exc.status_code, message)
