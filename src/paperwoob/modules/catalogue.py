"""Module catalogue: signed indexes stored per repository (WM-20, WM-14).

A refresh downloads and verifies a repository index
(:mod:`paperwoob.modules.repository`), parses it
(:mod:`paperwoob.modules.index`) and replaces that repository's catalogue
entries. Installed modules (rows of ``modules``) then get the version offered
by the repository that wins for them: the enabled repository with the highest
priority, the most recently added one on a tie — woob's "last line of
``sources.list`` wins", made explicit.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import audit, settings_store
from paperwoob.config import Settings
from paperwoob.db.models import CatalogueEntry, Module, ModuleEvent, Repository
from paperwoob.db.types import utcnow
from paperwoob.enums import ModuleEventKind, ModuleStatus, RepositoryKind
from paperwoob.module_paths import woob_core_version
from paperwoob.modules.gpg import GpgvVerifier, SignatureError
from paperwoob.modules.index import IndexFormatError, ParsedIndex, parse_index
from paperwoob.modules.repository import (
    MAX_KEYRING_BYTES,
    KeyringRejectedError,
    RepositoryClient,
    RepositoryError,
    RepositoryUntrustedError,
    SignatureVerifier,
    SignedIndex,
    TrustedKeyring,
    fetch_signed_index,
    official_repository_url,
)
from paperwoob.storage import WoobPaths, write_private

#: Marker used in ``module_events.module`` for repository-wide events.
REPOSITORY_WIDE = "*"
#: Alert raised when a repository presents another keyring (WM-10).
KEYRING_ALERT = "woob_keyring"
_MAX_ERROR = 1000


@dataclass(frozen=True, slots=True)
class RefreshResult:
    repository_id: int
    url: str
    index: SignedIndex = field(repr=False)
    parsed: ParsedIndex = field(repr=False)
    changed: bool

    @property
    def compatible(self) -> int:
        return sum(1 for entry in self.parsed.entries if entry.compatible)


@dataclass(frozen=True, slots=True)
class Offer:
    """The catalogue entry that wins for a module name, and its repository."""

    entry: CatalogueEntry
    repository: Repository


def repository_allowed(repository: Repository, settings: Settings) -> bool:
    """WM-12, WM-13: third-party and unsigned repositories follow their flags."""
    if repository.url == official_repository_url():
        return True
    if repository.kind is RepositoryKind.SIGNED:
        return settings.allow_custom_repositories
    return settings.allow_unsigned_repositories


def apply_repository_flags(session: Session, settings: Settings, *, actor: str) -> list[str]:
    """Disable the repositories the environment no longer allows; returns their URLs.

    Turning ``PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES`` off must stop third-party
    code, not only the addition of new repositories.
    """
    disabled = []
    for repository in session.scalars(select(Repository).where(Repository.enabled.is_(True))):
        if repository_allowed(repository, settings):
            continue
        repository.enabled = False
        repository.last_error = "disabled: not allowed by the environment"
        audit.record(
            session,
            "repository.disabled",
            actor=actor,
            target=repository.url,
            details={"reason": "environment"},
        )
        disabled.append(repository.url)
    if disabled:
        session.flush()
        update_module_states(session)
    return disabled


def ensure_official_repository(session: Session, settings: Settings) -> Repository:
    url = official_repository_url()
    repository = session.scalar(select(Repository).where(Repository.url == url))
    if repository is None:
        repository = Repository(url=url, kind=RepositoryKind.SIGNED, priority=0, enabled=True)
        session.add(repository)
    # The pin of the image (or PAPERWOOB_WOOB_KEYRING_FINGERPRINT) is authoritative.
    repository.keyring_fingerprint = settings.woob_keyring_fingerprint
    session.flush()
    apply_repository_flags(session, settings, actor=audit.SYSTEM_ACTOR)
    return repository


def pinned_fingerprint(repository: Repository, settings: Settings) -> str:
    if repository.url == official_repository_url():
        return settings.woob_keyring_fingerprint
    if repository.kind is not RepositoryKind.SIGNED or not repository.keyring_fingerprint:
        raise RepositoryUntrustedError(f"{repository.url}: no pinned keyring")
    return repository.keyring_fingerprint


def _keyring_path(settings: Settings, sha256: str) -> Path:
    return WoobPaths.under(settings.data_dir).root / "keyrings" / f"{sha256}.gpg"


def load_keyring(settings: Settings, repository: Repository) -> TrustedKeyring:
    """The keyring kept by the last refresh, checked again against the pin."""
    pin = pinned_fingerprint(repository, settings)
    path = _keyring_path(settings, pin)
    try:
        if path.stat().st_size > MAX_KEYRING_BYTES:
            raise RepositoryUntrustedError(f"{repository.url}: stored keyring too large")
        data = path.read_bytes()
    except OSError:
        raise RepositoryUntrustedError(
            f"{repository.url}: keyring not available offline, refresh the repository first"
        ) from None
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, pin):
        raise RepositoryUntrustedError(f"{repository.url}: stored keyring does not match the pin")
    return TrustedKeyring(data=data, sha256=digest)


def _fail(session: Session, repository: Repository, message: str) -> None:
    repository.last_error = message[:_MAX_ERROR]
    session.commit()


def refresh_repository(
    session: Session,
    settings: Settings,
    repository: Repository,
    *,
    actor: str,
    client: RepositoryClient | None = None,
    verifier: SignatureVerifier | None = None,
) -> RefreshResult:
    """Fetch, verify and store one repository index. Commits the session."""
    if repository.kind is not RepositoryKind.SIGNED:
        raise RepositoryError(f"{repository.url}: only signed repositories can be refreshed")
    if not repository_allowed(repository, settings):
        raise RepositoryUntrustedError(
            f"{repository.url}: third-party repositories are not allowed "
            "(PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES)"
        )
    if not repository.enabled:
        raise RepositoryError(f"{repository.url}: repository disabled")
    url = repository.url
    try:
        checker = verifier or GpgvVerifier.locate(settings.worker_sandbox.value)
        signed = fetch_signed_index(
            url, pinned_fingerprint(repository, settings), client=client, verifier=checker
        )
        parsed = parse_index(signed.data, woob_core_version())
        if repository.index_update is not None and parsed.update < repository.index_update:
            raise RepositoryUntrustedError(
                f"{url}: index dated {parsed.update} is older than the one already "
                f"accepted ({repository.index_update}): possible replay, refused"
            )
    except KeyringRejectedError as exc:
        details = {"repository": url, "presented": exc.presented, "expected": exc.expected}
        session.add(
            ModuleEvent(
                module=REPOSITORY_WIDE,
                event=ModuleEventKind.KEYRING_REJECTED,
                actor=actor,
                details=details,
            )
        )
        audit.record(
            session, "repository.keyring_rejected", actor=actor, target=url, details=details
        )
        # WM-10: an alert, not only a log line. ``kind`` names the repository.
        settings_store.raise_alert(session, KEYRING_ALERT, url, str(exc))
        _fail(session, repository, str(exc))
        raise
    except RepositoryUntrustedError as exc:
        audit.record(
            session, "repository.untrusted", actor=actor, target=url, details={"error": str(exc)}
        )
        _fail(session, repository, str(exc))
        raise
    except IndexFormatError as exc:
        _fail(session, repository, f"{url}: {exc}")
        raise RepositoryError(f"{url}: {exc}") from None
    except (RepositoryError, SignatureError) as exc:
        _fail(session, repository, str(exc))
        raise

    changed = repository.index_sha256 != signed.sha256
    # Kept so that rollbacks and restorations can verify archives offline.
    write_private(_keyring_path(settings, signed.keyring.sha256), signed.keyring.data)
    _store_entries(session, repository, parsed)
    repository.name = parsed.name
    repository.index_update = parsed.update
    repository.index_sha256 = signed.sha256
    repository.obsolete = parsed.obsolete
    repository.last_index_update = utcnow()
    repository.last_error = None
    alert = settings_store.get_alert(session, KEYRING_ALERT)
    if alert and alert.get("kind") == url:
        settings_store.clear_alert(session, KEYRING_ALERT)
    session.flush()
    update_module_states(session)
    session.commit()
    return RefreshResult(
        repository_id=repository.id, url=url, index=signed, parsed=parsed, changed=changed
    )


def _store_entries(session: Session, repository: Repository, parsed: ParsedIndex) -> None:
    existing = {
        entry.name: entry
        for entry in session.scalars(
            select(CatalogueEntry).where(CatalogueEntry.repository_id == repository.id)
        )
    }
    seen: set[str] = set()
    for item in parsed.entries:
        seen.add(item.name)
        entry = existing.get(item.name)
        if entry is None:
            entry = CatalogueEntry(repository_id=repository.id, name=item.name)
            session.add(entry)
        entry.version = item.version
        entry.capabilities = list(item.capabilities)
        entry.dependencies = list(item.dependencies)
        entry.description = item.description
        entry.maintainer = item.maintainer
        entry.license = item.license
        entry.woob_spec = item.woob_spec
        entry.compatible = item.compatible
    for name, entry in existing.items():
        if name not in seen:
            session.delete(entry)


def offers(session: Session) -> dict[str, Offer]:
    """The winning catalogue entry of every module name (WM-14)."""
    rows = session.execute(
        select(CatalogueEntry, Repository)
        .join(Repository, CatalogueEntry.repository_id == Repository.id)
        .where(Repository.enabled.is_(True))
        .order_by(Repository.priority, Repository.id)
    )
    result: dict[str, Offer] = {}
    for entry, repository in rows:
        result[entry.name] = Offer(entry, repository)
    return result


def update_module_states(session: Session) -> None:
    """Recompute ``available_version`` and ``status`` of installed modules."""
    winners = offers(session)
    for module in session.scalars(select(Module)):
        offer = winners.get(module.name)
        available = offer.entry.version if offer and offer.entry.compatible else None
        module.available_version = available
        if module.status in {ModuleStatus.TAMPERED, ModuleStatus.ERROR}:
            continue
        if module.installed_version is None:
            module.status = ModuleStatus.NOT_INSTALLED
        elif available is not None and int(available) > int(module.installed_version):
            module.status = ModuleStatus.UPDATE_AVAILABLE
        else:
            module.status = ModuleStatus.UP_TO_DATE
