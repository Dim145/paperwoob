"""Data shown on every page: navigation, alerts, Paperless status, versions."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING, Final

from sqlalchemy import func, select

from paperwoob import settings_store
from paperwoob.db.models import Account, Setting
from paperwoob.enums import AccountStatus
from paperwoob.module_paths import woob_core_version
from paperwoob.paperless.target import env_locked
from paperwoob.sync.engine import PAPERLESS_ALERT

if TYPE_CHECKING:
    from paperwoob.web.context import Ctx

#: Account statuses that need the user (EF-14), shown as an alert dot.
ATTENTION: Final = frozenset(
    {
        AccountStatus.LOGIN_REQUIRED,
        AccountStatus.ACTION_NEEDED,
        AccountStatus.INVALID_CREDENTIALS,
        AccountStatus.CONFIG_REVIEW,
        AccountStatus.MODULE_ERROR,
        AccountStatus.MODULE_TAMPERED,
    }
)


@dataclass(frozen=True, slots=True)
class NavItem:
    href: str
    label: str
    active: bool
    alert: bool = False


@dataclass(frozen=True, slots=True)
class Sidebar:
    host: str
    nav: list[NavItem]
    paperless_state: str  # "ok" | "error" | "unset"
    paperless_label: str
    versions: str


@cache
def _woob_version() -> str:
    try:
        return woob_core_version()
    except Exception:  # noqa: BLE001 - informative only
        return "?"


def paperless_configured(ctx: Ctx) -> bool:
    """URL and token are known (without decrypting the token)."""
    url = ctx.settings.paperless_url or settings_store.get(ctx.db, settings_store.PAPERLESS_URL)
    if not url:
        return False
    if env_locked(ctx.settings)["token"]:
        return True
    row = ctx.db.get(Setting, settings_store.PAPERLESS_TOKEN)
    return row is not None and row.value_enc is not None


def paperless_state(ctx: Ctx) -> str:
    if not paperless_configured(ctx):
        return "unset"
    return "error" if settings_store.get_alert(ctx.db, PAPERLESS_ALERT) else "ok"


def modules_alert(ctx: Ctx) -> bool:
    """WM-10, WM-26: an altered module or a refused keyring."""
    from paperwoob.modules.catalogue import KEYRING_ALERT  # noqa: PLC0415
    from paperwoob.modules.integrity import TAMPERED_ALERT  # noqa: PLC0415

    return any(settings_store.get_alert(ctx.db, name) for name in (TAMPERED_ALERT, KEYRING_ALERT))


def accounts_need_attention(ctx: Ctx) -> int:
    return int(
        ctx.db.scalar(
            select(func.count()).select_from(Account).where(Account.status.in_(ATTENTION))
        )
        or 0
    )


def sidebar(ctx: Ctx) -> Sidebar:
    from paperwoob import __version__  # noqa: PLC0415

    _ = ctx.t.gettext
    path = ctx.request.url.path
    host = (ctx.request.headers.get("host") or "").split(":")[0][:100]
    entries = [
        ("/", _("Dashboard"), path == "/", False),
        (
            "/accounts",
            _("Accounts"),
            path.startswith("/accounts"),
            accounts_need_attention(ctx) > 0,
        ),
        ("/history", _("History"), path.startswith(("/history", "/runs")), False),
        ("/modules", _("woob modules"), path.startswith("/modules"), modules_alert(ctx)),
        ("/settings", _("Settings"), path.startswith("/settings"), False),
        ("/security", _("Security"), path.startswith("/security"), False),
    ]
    state = paperless_state(ctx)
    labels = {
        "ok": _("Paperless connected"),
        "error": _("Paperless unreachable"),
        "unset": _("Paperless not configured"),
    }
    return Sidebar(
        host=host,
        nav=[NavItem(href, label, active, alert) for href, label, active, alert in entries],
        paperless_state=state,
        paperless_label=labels[state],
        versions=_(
            "paperwoob {version} with woob {woob}", version=__version__, woob=_woob_version()
        ),
    )
