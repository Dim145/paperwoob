"""Where Paperless is: environment first, then the stored settings (spec 6.1)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.config import Settings
from paperwoob.logging_setup import registry
from paperwoob.paperless.client import Target
from paperwoob.sensitive import Secret
from paperwoob.vault import Vault


def resolve_target(settings: Settings, session: Session, vault: Vault) -> Target | None:
    """Return the Paperless target, or None when it is not configured yet."""
    url = settings.paperless_url or settings_store.get(session, settings_store.PAPERLESS_URL)
    token = settings.paperless_token
    if token is None:
        stored = settings_store.get_secret(session, vault, settings_store.PAPERLESS_TOKEN)
        token = Secret(stored) if stored else None
    if not url or token is None:
        return None
    registry.register(token.reveal())  # masked in every log line (ES-06)
    public = (
        (settings.paperless_public_url if settings.paperless_url else None)
        or settings_store.get(session, settings_store.PAPERLESS_PUBLIC_URL)
        or url
    )
    return Target(url=url, public_url=public, token=token, ca_bundle=settings.ca_bundle)


def env_locked(settings: Settings) -> dict[str, bool]:
    """Which Paperless settings come from the environment (shown locked, EF-65)."""
    return {
        "url": settings.paperless_url is not None,
        "token": settings.paperless_token is not None,
    }
