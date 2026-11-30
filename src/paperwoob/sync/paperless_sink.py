"""Paperless-ngx sink (EF-20 to EF-27, EF-36, EF-40, EF-43).

Uploads happen while the worker session is open; consumption tasks are
followed afterwards (``finish``), so that a slow OCR never keeps a website
session open. Documents whose task is still running stay ``uploaded`` and are
checked again at the next synchronisation.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.classification import (
    FieldTarget,
    Mapping,
    custom_field_values,
    merge,
    render_title,
    title_values,
)
from paperwoob.db.models import Account, CustomFieldMapping, Document, Subscription, TypeMapping
from paperwoob.enums import DocumentStatus, ErrorKind
from paperwoob.paperless.client import (
    PaperlessClient,
    PaperlessError,
    PaperlessRejected,
    UploadMetadata,
)
from paperwoob.sync.sinks import Delivery, DeliveryTarget, safe_component
from paperwoob.worker.client import TransitFile

#: Documents failing in Paperless this many times become permanent failures.
MAX_ATTEMPTS: Final = 5
#: A task Paperless no longer knows about after this delay is considered lost.
LOST_TASK_AFTER: Final = timedelta(hours=6)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(slots=True)
class _Context:
    type_table: dict[str, int] = field(default_factory=dict)
    tags_by_name: dict[str, int] = field(default_factory=dict)
    system_tag: int | None = None
    year_tag: bool = False
    fields: dict[str, FieldTarget] = field(default_factory=dict)
    can_create_tags: bool = True


def source_id(account: Account, subscription: Subscription, document_id: str) -> str:
    """EF-27: ``module:account:subscription:document``."""
    return f"{account.module}:{account.id}:{subscription.remote_id}:{document_id}"[:128]


class PaperlessSink:
    #: The engine checks the global Paperless alert before synchronising.
    uses_paperless = True

    def __init__(
        self,
        client: PaperlessClient,
        *,
        poll_timeout: float = 300.0,
        poll_interval: float = 3.0,
        max_poll_interval: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
        stop: threading.Event | None = None,
    ) -> None:
        self.client = client
        #: Set when the server stops: unfinished tasks are followed at the
        #: next run instead (EF-40).
        self.stop = stop
        self.poll_timeout = poll_timeout
        self.poll_interval = poll_interval
        self.max_poll_interval = max_poll_interval
        self.sleep = sleep
        self._ctx = _Context()
        self.warnings: list[str] = []

    # ------------------------------------------------------------------ preparation

    def begin(self, session: Session, account: Account, *, dry_run: bool) -> list[str]:
        ctx = _Context(can_create_tags=not dry_run)
        ctx.type_table = {
            m.woob_type: m.paperless_document_type_id for m in session.scalars(select(TypeMapping))
        }
        ctx.tags_by_name = {t.name.casefold(): t.id for t in self.client.list_objects("tags")}
        ctx.year_tag = settings_store.year_tag(session)
        ctx.fields = self._field_targets(session, account)
        self._ctx = ctx
        self.warnings = []
        name = settings_store.system_tag(session)
        if name:
            ctx.system_tag = self._tag(name)
        return list(self.warnings)

    def _field_targets(self, session: Session, account: Account) -> dict[str, FieldTarget]:
        rows = session.scalars(
            select(CustomFieldMapping).where(
                (CustomFieldMapping.account_id.is_(None))
                | (CustomFieldMapping.account_id == account.id)
            )
        ).all()
        if not rows:
            return {}
        types = {f.id: f.data_type or "" for f in self.client.list_objects("custom_fields")}
        chosen: dict[str, CustomFieldMapping] = {}
        for row in rows:  # the account scope overrides the global one
            if row.source_field not in chosen or row.account_id is not None:
                chosen[row.source_field] = row
        targets: dict[str, FieldTarget] = {}
        for source, row in chosen.items():
            data_type = types.get(row.paperless_custom_field_id)
            if data_type is None:
                self.warnings.append(
                    f"custom field #{row.paperless_custom_field_id} no longer exists"
                )
                continue
            targets[source] = FieldTarget(row.paperless_custom_field_id, data_type)
        return targets

    def _tag(self, name: str) -> int | None:
        """Id of a tag, created (without auto-matching) when allowed (EF-22, EF-25)."""
        existing = self._ctx.tags_by_name.get(name.casefold())
        if existing is not None or not self._ctx.can_create_tags:
            return existing
        try:
            created = self.client.create_object("tags", name)
        except PaperlessRejected as error:
            self.warnings.append(f"tag {name!r} could not be created: {error.message}")
            return None
        except PaperlessError as error:
            if error.kind is not ErrorKind.PAPERLESS_AUTH:
                raise
            self._ctx.can_create_tags = False
            self.warnings.append(f"tag {name!r} is missing and the token may not create tags")
            return None
        self._ctx.tags_by_name[name.casefold()] = created.id
        return created.id

    # ------------------------------------------------------------------ classification

    def _metadata(self, target: DeliveryTarget) -> UploadMetadata:
        account, sub, doc = target.account, target.subscription, target.document
        extra: list[int] = []
        if self._ctx.system_tag is not None:
            extra.append(self._ctx.system_tag)
        if self._ctx.year_tag and doc.date:
            year = self._tag(str(doc.date.year))
            if year is not None:
                extra.append(year)
        classification = merge(
            type_table=self._ctx.type_table,
            doc_type=doc.type,
            account=Mapping.model_validate(account.mapping or {}),
            subscription=Mapping.model_validate(sub.mapping_override)
            if sub.mapping_override
            else None,
            extra_tags=tuple(extra),
        )
        title = render_title(
            classification.title_template,
            title_values(account=account.name, subscription=sub.label, document=doc),
        )
        fields = custom_field_values(self._ctx.fields, doc, source_id(account, sub, doc.id))
        if fields.skipped:
            self.warnings.append(
                f"custom fields not sent for {doc.id}: {', '.join(fields.skipped)}"
            )
        return UploadMetadata(
            title=title,
            created=doc.date.isoformat() if doc.date else None,
            correspondent=classification.correspondent,
            document_type=classification.document_type,
            storage_path=classification.storage_path,
            tags=classification.tags,
            custom_fields=fields.values,
        )

    def describe(self, target: DeliveryTarget) -> dict[str, Any]:
        meta = self._metadata(target)
        return {
            "title": meta.title,
            "correspondent": meta.correspondent,
            "document_type": meta.document_type,
            "storage_path": meta.storage_path,
            "tags": list(meta.tags),
            "custom_fields": sorted(meta.custom_fields),
        }

    # ------------------------------------------------------------------ delivery

    def deliver(self, transit: TransitFile, target: DeliveryTarget) -> Delivery:
        # EF-36: content already in Paperless (needs the optional view_document).
        existing = self.client.find_by_checksum(transit.sha256)
        if existing is not None:
            return Delivery(
                DocumentStatus.IMPORTED_DUPLICATE,
                reference=self.client.document_url(existing),
                paperless_document_id=existing,
            )
        meta = self._metadata(target)
        filename = f"{safe_component(meta.title, 'document', limit=100)}.{transit.format}"
        task_id = self.client.upload(transit.path, filename, transit.format, meta)
        return Delivery(DocumentStatus.UPLOADED, paperless_task_id=task_id)

    # ------------------------------------------------------------------ task tracking (EF-40)

    def finish(self, session: Session, account: Account) -> dict[str, int]:
        counters = {"imported": 0, "duplicates": 0, "failed": 0, "pending": 0}
        deadline = time.monotonic() + self.poll_timeout
        interval = self.poll_interval
        while True:
            pending = session.scalars(
                select(Document).where(
                    Document.account_id == account.id,
                    Document.status == DocumentStatus.UPLOADED,
                )
            ).all()
            for doc in pending:
                self._update(doc, counters)
            session.commit()
            still = [d for d in pending if d.status is DocumentStatus.UPLOADED]
            stopping = self.stop is not None and self.stop.is_set()
            if not still or stopping or time.monotonic() >= deadline:
                counters["pending"] = len(still)
                return counters
            # Back off: a large first import must not hammer Paperless.
            if self.stop is not None:
                self.stop.wait(interval)
            else:
                self.sleep(interval)
            interval = min(interval * 1.5, self.max_poll_interval)

    def _update(self, doc: Document, counters: dict[str, int]) -> None:
        if not doc.paperless_task_id:
            self._failed(doc, ErrorKind.PAPERLESS_UNREACHABLE, "upload task unknown", counters)
            return
        task = self.client.task(doc.paperless_task_id)
        if task is None:
            if doc.updated_at < _now() - LOST_TASK_AFTER:
                self._failed(
                    doc, ErrorKind.PAPERLESS_UNREACHABLE, "Paperless lost the task", counters
                )
            return
        if not task.done:
            return
        if task.status == "success" and task.document_id is not None:
            doc.status = DocumentStatus.IMPORTED
            doc.paperless_document_id = task.document_id
            doc.imported_at = _now()
            doc.error_kind = doc.error_message = None
            counters["imported"] += 1
        elif task.duplicate_of is not None:
            doc.status = DocumentStatus.IMPORTED_DUPLICATE
            doc.paperless_document_id = task.duplicate_of
            doc.imported_at = _now()
            doc.error_kind = doc.error_message = None
            counters["duplicates"] += 1
        else:
            self._failed(
                doc, ErrorKind.PAPERLESS_REJECTED, f"consumption failed: {task.error}", counters
            )

    @staticmethod
    def _failed(doc: Document, kind: ErrorKind, message: str, counters: dict[str, int]) -> None:
        doc.attempts = (doc.attempts or 0) + 1
        doc.error_kind = kind
        doc.error_message = message[:2000]
        doc.paperless_task_id = None
        doc.status = (
            DocumentStatus.FAILED_PERMANENT
            if doc.attempts >= MAX_ATTEMPTS
            else DocumentStatus.FAILED_TRANSIENT
        )
        counters["failed"] += 1
