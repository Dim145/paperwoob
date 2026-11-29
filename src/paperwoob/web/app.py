"""FastAPI application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from paperwoob import __version__
from paperwoob.config import Settings
from paperwoob.web.middleware import HostCheckMiddleware, SecurityHeadersMiddleware
from paperwoob.worker.client import registry as worker_registry

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    yield
    # CT-10: on SIGTERM, stop the workers before the process exits.
    stopped = worker_registry.terminate_all()
    if stopped:
        logger.info("stopped %d running worker(s)", stopped)


def create_app(settings: Settings, engine: Engine) -> FastAPI:
    app = FastAPI(
        lifespan=lifespan,
        title="paperwoob",
        version=__version__,
        # No public schema or interactive docs: less surface, nothing to leak.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.engine = engine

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

    # Starlette wraps in reverse order: the last added runs first. The headers
    # middleware is outermost so that even a rejected Host gets them.
    app.add_middleware(HostCheckMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(SecurityHeadersMiddleware)
    return app
