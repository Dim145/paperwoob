"""Paperless data for the interface: live lists (EF-22) and public links (EF-41)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

from paperwoob import settings_store
from paperwoob.paperless.client import NamedObject, PaperlessClient, PaperlessError
from paperwoob.paperless.target import resolve_target
from paperwoob.web.context import Ctx


@dataclass(slots=True)
class Lists:
    correspondents: list[NamedObject] = field(default_factory=list)
    document_types: list[NamedObject] = field(default_factory=list)
    tags: list[NamedObject] = field(default_factory=list)
    storage_paths: list[NamedObject] = field(default_factory=list)
    custom_fields: list[NamedObject] = field(default_factory=list)
    error: str = ""
    configured: bool = True

    def name(self, kind: str, object_id: int | None) -> str:
        if object_id is None:
            return ""
        for obj in getattr(self, kind):
            if obj.id == object_id:
                return str(obj.name)
        return f"#{object_id}"


@contextmanager
def client(ctx: Ctx) -> Iterator[PaperlessClient | None]:
    target = resolve_target(ctx.settings, ctx.db, ctx.vault)
    if target is None:
        yield None
        return
    with PaperlessClient(target, timeout=15.0) as paperless:
        yield paperless


def load(ctx: Ctx, *, custom_fields: bool = True) -> Lists:
    lists = Lists()
    try:
        with client(ctx) as paperless:
            if paperless is None:
                return Lists(configured=False)
            lists.correspondents = paperless.list_objects("correspondents")
            lists.document_types = paperless.list_objects("document_types")
            lists.tags = paperless.list_objects("tags")
            lists.storage_paths = paperless.list_objects("storage_paths")
            if custom_fields:
                lists.custom_fields = paperless.list_objects("custom_fields")
    except PaperlessError as error:
        lists.error = error.message
    return lists


def public_base(ctx: Ctx) -> str | None:
    """Base URL for links to Paperless documents (no token needed)."""
    if ctx.settings.paperless_url:
        return (ctx.settings.paperless_public_url or ctx.settings.paperless_url).rstrip("/")
    value = settings_store.get(ctx.db, settings_store.PAPERLESS_PUBLIC_URL) or settings_store.get(
        ctx.db, settings_store.PAPERLESS_URL
    )
    return value.rstrip("/") if value else None


def document_link(base: str | None, document_id: int | None) -> str | None:
    if not base or document_id is None:
        return None
    return f"{base}/documents/{int(document_id)}/details"
