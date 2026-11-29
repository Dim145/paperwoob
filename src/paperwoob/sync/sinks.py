"""Where synchronised documents go.

J1 provides a local directory (command-line synchronisation); the Paperless
sink (J2) implements the same interface.
"""

from __future__ import annotations

import os
import re
import shutil
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from paperwoob.enums import DocumentStatus
from paperwoob.providers.base import RemoteDocument
from paperwoob.worker.client import TransitFile

_UNSAFE: Final = re.compile(r"[^\w .()\-]+", re.UNICODE)
_SPACES: Final = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class DeliveryTarget:
    account_name: str
    subscription_label: str
    document: RemoteDocument


@dataclass(frozen=True, slots=True)
class Delivery:
    status: DocumentStatus
    reference: str | None = None


class Sink(Protocol):
    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery: ...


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

    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery:
        doc = target.document
        directory = (
            self.root
            / safe_component(target.account_name, "account")
            / safe_component(target.subscription_label, "subscription")
        )
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not directory.resolve().is_relative_to(self.root):
            raise PermissionError("refusing to write outside the output directory")
        when = doc.date.isoformat() if doc.date else "undated"
        stem = f"{when}_{safe_component(doc.label, 'document')}"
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
