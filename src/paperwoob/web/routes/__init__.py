"""Web routes. Every handler is synchronous (FastAPI runs it in its thread
pool): argon2, SQLite and worker calls never block the event loop."""

from __future__ import annotations

from fastapi import APIRouter

from paperwoob.web.routes import (
    account_login,
    accounts,
    api,
    auth,
    dashboard,
    history,
    modules_pages,
    security_pages,
    settings_pages,
    setup,
)

ROUTERS: list[APIRouter] = [
    auth.router,
    setup.router,
    dashboard.router,
    accounts.router,
    account_login.router,
    history.router,
    modules_pages.router,
    settings_pages.router,
    security_pages.router,
    api.router,
]
