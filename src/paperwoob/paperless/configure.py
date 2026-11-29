"""Saving and checking the Paperless connection (EF-02 step 3, EF-65, ES-31).

Shared by the setup wizard and the settings page. Values provided by the
environment take precedence and cannot be changed here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.config import Settings, parse_http_url
from paperwoob.messages import N_
from paperwoob.paperless.client import AccessReport, PaperlessClient, PaperlessError
from paperwoob.paperless.target import env_locked, resolve_target
from paperwoob.sync.engine import PAPERLESS_ALERT
from paperwoob.vault import Vault

#: Alert name raised while the Paperless token has administration rights.
ADMIN_TOKEN_ALERT: Final = "paperless_admin"  # noqa: S105 - alert name, not a secret


class ConfigureError(ValueError):
    """A user-facing problem (English message, translated by the interface)."""


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    report: AccessReport | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.report is not None and self.report.usable


def save(
    session: Session,
    vault: Vault,
    settings: Settings,
    *,
    url: str,
    public_url: str,
    token: str,
    actor: str,
) -> None:
    """Store the URL, public URL and (if given) token. An empty token keeps the stored one."""
    locked = env_locked(settings)
    if not locked["url"]:
        try:
            clean_url = parse_http_url(url.strip(), name="url")
            clean_public = (
                parse_http_url(public_url.strip(), name="public url")
                if public_url.strip()
                else None
            )
        except ValueError:
            raise ConfigureError(N_("Enter a valid http:// or https:// address.")) from None
        settings_store.set_value(session, settings_store.PAPERLESS_URL, clean_url, actor=actor)
        settings_store.set_value(
            session, settings_store.PAPERLESS_PUBLIC_URL, clean_public, actor=actor
        )
    if not locked["token"]:
        token = token.strip()
        if token:
            if len(token) > 512 or any(ch.isspace() for ch in token):
                raise ConfigureError(N_("This token is not valid."))
            settings_store.set_secret(
                session, vault, settings_store.PAPERLESS_TOKEN, token, actor=actor
            )
        elif settings_store.get_secret(session, vault, settings_store.PAPERLESS_TOKEN) is None:
            raise ConfigureError(N_("Enter the API token of the Paperless user."))


def check(session: Session, vault: Vault, settings: Settings) -> CheckOutcome:
    """Test the connection and the token's rights; updates the global alert."""
    target = resolve_target(settings, session, vault)
    if target is None:
        return CheckOutcome(None, N_("Paperless is not configured yet."))
    try:
        with PaperlessClient(target) as client:
            report = client.access_report()
    except PaperlessError as error:
        settings_store.raise_alert(session, PAPERLESS_ALERT, error.kind.value, error.message)
        return CheckOutcome(None, error.message)
    if report.usable:
        settings_store.clear_alert(session, PAPERLESS_ALERT)
    # ES-31: an administration token stays signalled until it is replaced.
    if report.is_admin:
        settings_store.raise_alert(
            session, ADMIN_TOKEN_ALERT, ADMIN_TOKEN_ALERT, "token with administration rights"
        )
    else:
        settings_store.clear_alert(session, ADMIN_TOKEN_ALERT)
    return CheckOutcome(report)
