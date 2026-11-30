"""Where synchronised documents go.

A sink is prepared once per synchronisation (``begin``), receives every
downloaded document (``deliver``), can describe what it would do in a dry run
(``describe``) and completes asynchronous work at the end (``finish``, used by
Paperless to follow its consumption tasks).
"""

from __future__ import annotations

import os
import re
import shutil
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Protocol

from paperwoob.enums import DocumentStatus
from paperwoob.providers.base import RemoteDocument
from paperwoob.worker.client import TransitFile

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from paperwoob.db.models import Account, Subscription

_UNSAFE: Final = re.compile(r"[^\w .()\-]+", re.UNICODE)
_SPACES: Final = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class DeliveryTarget:
    account: Account
    subscription: Subscription
    document: RemoteDocument


@dataclass(frozen=True, slots=True)
class Delivery:
    status: DocumentStatus
    #: Human-facing location (file path, Paperless link).
    reference: str | None = None
    paperless_task_id: str | None = None
    paperless_document_id: int | None = None


class Sink(Protocol):
    def begin(self, session: Session, account: Account, *, dry_run: bool) -> list[str]:
        """Prepare a synchronisation; returns warnings for the run log.

        In a dry run, nothing may be written (EF-34)."""
        ...

    def describe(self, target: DeliveryTarget) -> dict[str, Any]: ...

    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery: ...

    def finish(self, session: Session, account: Account) -> dict[str, int]:
        """Complete pending work; returns counters to merge into the run."""
        ...


def safe_component(text: str, fallback: str, limit: int = 80) -> str:
    """A single, harmless path component built from untrusted text (labels...)."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = "".join(ch for ch in cleaned if not unicodedata.category(ch).startswith("C"))
    cleaned = _UNSAFE.sub("_", cleaned)
    cleaned = _SPACES.sub(" ", cleaned).strip(" ._")
    return cleaned[:limit].rstrip(" ._") or fallback


class LocalDirectorySink:
    """Copies documents to ``<root>/<account>/<subscription>/<date>_<label>.<ext>``."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def begin(self, session: Session, account: Account, *, dry_run: bool) -> list[str]:
        return []

    def finish(self, session: Session, account: Account) -> dict[str, int]:
        return {}

    def _directory(self, target: DeliveryTarget) -> Path:
        return (
            self.root
            / safe_component(target.account.name, "account")
            / safe_component(target.subscription.label, "subscription")
        )

    @staticmethod
    def _stem(doc: RemoteDocument) -> str:
        when = doc.date.isoformat() if doc.date else "undated"
        return f"{when}_{safe_component(doc.label, 'document')}"

    def describe(self, target: DeliveryTarget) -> dict[str, Any]:
        path = self._directory(target) / self._stem(target.document)
        return {"destination": str(path.relative_to(self.root))}

    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery:
        directory = self._directory(target)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not directory.resolve().is_relative_to(self.root):
            raise PermissionError("refusing to write outside the output directory")
        stem = self._stem(target.document)
        ext = transit.format if transit.format.isalnum() else "bin"
        for attempt in range(1, 1000):
            suffix = "" if attempt == 1 else f"_{attempt}"
            path = directory / f"{stem}{suffix}.{ext}"
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                continue
            with os.fdopen(fd, "wb") as out, transit.path.open("rb") as src:
                shutil.copyfileobj(src, out)
            return Delivery(DocumentStatus.IMPORTED, str(path.relative_to(self.root)))
        raise FileExistsError(f"too many documents named {stem}")


class DiagnosticSink:
    """Diagnostic runs (spec 4.7) deliver nothing and need no Paperless."""

    def begin(self, session: Session, account: Account, *, dry_run: bool) -> list[str]:
        return ["diagnostic run: nothing is downloaded or delivered"]

    def describe(self, target: DeliveryTarget) -> dict[str, Any]:
        return {}

    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery:
        raise RuntimeError("a diagnostic run delivers nothing")

    def finish(self, session: Session, account: Account) -> dict[str, int]:
        return {}
