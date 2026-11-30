"""ORM models (spec section 9).

Columns suffixed ``_enc`` hold AES-256-GCM ciphertexts bound to their
location (ES-01). The schema follows data minimisation (ES-40): no document
content, no amount, nothing that deduplication or display does not need.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    Enum,
    ForeignKey,
    Index,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from paperwoob.db.types import UTCDateTime, utcnow
from paperwoob.enums import (
    AccountStatus,
    ApiTokenScope,
    DocumentStatus,
    ErrorKind,
    InitialImportMode,
    InteractionKind,
    ModuleEventKind,
    ModuleStatus,
    ModuleUpdatePolicy,
    RepositoryKind,
    RunMode,
    RunStatus,
    RunTrigger,
)

# Deterministic constraint names: required by Alembic's batch mode on SQLite.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def _enum[E: StrEnum](enum: type[E]) -> Enum:
    """Store a StrEnum as its value, validated in Python, without a DB constraint."""
    return Enum(
        enum,
        native_enum=False,
        create_constraint=False,
        validate_strings=True,
        length=32,
        values_callable=lambda members: [member.value for member in members],
    )


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - SQLAlchemy API
        datetime: UTCDateTime(),
        dict[str, Any]: JSON,
        list[str]: JSON,
        list[dict[str, Any]]: JSON,
        bytes: LargeBinary,
    }


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


# --------------------------------------------------------------------------- web access


class User(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    totp_secret_enc: Mapped[bytes | None]
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    recovery_codes_hash: Mapped[list[str] | None]
    failed_attempts: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    #: Last accepted TOTP time step: a code is never accepted twice (replay).
    totp_last_step: Mapped[int | None]
    password_changed_at: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]


class WebSession(Base):
    __tablename__ = "web_sessions"

    #: SHA-256 of the 256-bit session identifier: the cookie value is never stored.
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(512))
    reauth_at: Mapped[datetime | None]


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scope: Mapped[ApiTokenScope] = mapped_column(_enum(ApiTokenScope))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text)
    value_enc: Mapped[bytes | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


# --------------------------------------------------------------------------- accounts


class Account(TimestampMixin, Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    provider: Mapped[str] = mapped_column(String(32), default="woob")
    module: Mapped[str] = mapped_column(String(64), index=True)
    config_enc: Mapped[bytes | None]
    #: Per secret field: ``stored`` (encrypted) or ``ask`` (never stored, WM-33).
    secret_modes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    enabled: Mapped[bool] = mapped_column(default=True)
    schedule: Mapped[str | None] = mapped_column(String(100))
    doc_types: Mapped[list[str] | None]
    prefer_pdf: Mapped[bool] = mapped_column(default=True)
    mapping: Mapped[dict[str, Any]] = mapped_column(default=dict)
    status: Mapped[AccountStatus] = mapped_column(_enum(AccountStatus), default=AccountStatus.NEW)
    status_message: Mapped[str | None] = mapped_column(Text)
    needs_review: Mapped[bool] = mapped_column(default=False)
    #: WM-34: parameters to point out in the form after a module update.
    review_fields: Mapped[list[str] | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    initial_import_mode: Mapped[InitialImportMode | None] = mapped_column(_enum(InitialImportMode))
    initial_import_since: Mapped[date | None] = mapped_column(Date)
    last_run_at: Mapped[datetime | None]
    next_run_at: Mapped[datetime | None]


class AccountSession(Base):
    """woob session storage (cookies, tokens) of one account (WM-51)."""

    __tablename__ = "account_sessions"

    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    storage_enc: Mapped[bytes]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class Subscription(TimestampMixin, Base):
    __tablename__ = "subscriptions"
    __table_args__ = (UniqueConstraint("account_id", "remote_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    remote_id: Mapped[str] = mapped_column(String(255))
    label: Mapped[str] = mapped_column(String(255))
    subscriber: Mapped[str | None] = mapped_column(String(255))
    is_fake: Mapped[bool] = mapped_column(default=False)
    enabled: Mapped[bool] = mapped_column(default=True)
    validity_date: Mapped[date | None] = mapped_column(Date)
    renew_date: Mapped[date | None] = mapped_column(Date)
    doc_types: Mapped[list[str] | None]
    mapping_override: Mapped[dict[str, Any] | None]


class Document(Base):
    """One remote document. Unique per (account, subscription, remote id) (EF-36).

    When an account is deleted with its history kept (EF-12), the foreign keys
    become NULL and the row is reduced to its label and date.
    """

    __tablename__ = "documents"
    __table_args__ = (
        UniqueConstraint("account_id", "subscription_id", "remote_id"),
        Index("ix_documents_account_status", "account_id", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int | None] = mapped_column(ForeignKey("accounts.id", ondelete="SET NULL"))
    subscription_id: Mapped[int | None] = mapped_column(
        ForeignKey("subscriptions.id", ondelete="SET NULL")
    )
    remote_id: Mapped[str | None] = mapped_column(String(255))
    # Attribute renamed so that it does not shadow ``datetime.date`` in annotations.
    doc_date: Mapped[date | None] = mapped_column("date", Date)
    label: Mapped[str] = mapped_column(String(500))
    doc_type: Mapped[str | None] = mapped_column(String(32))
    format: Mapped[str | None] = mapped_column(String(16))
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[DocumentStatus] = mapped_column(_enum(DocumentStatus), index=True)
    error_kind: Mapped[ErrorKind | None] = mapped_column(_enum(ErrorKind))
    error_message: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(default=0)
    paperless_task_id: Mapped[str | None] = mapped_column(String(64))
    paperless_document_id: Mapped[int | None]
    discovered_at: Mapped[datetime] = mapped_column(default=utcnow)
    imported_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (Index("ix_runs_account_created", "account_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    #: NULL for a global run. Runs are deleted with their account (EF-12).
    account_id: Mapped[int | None] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    #: The global run (EF-81) this account run belongs to.
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("runs.id", ondelete="CASCADE"), index=True
    )
    trigger: Mapped[RunTrigger] = mapped_column(_enum(RunTrigger))
    mode: Mapped[RunMode] = mapped_column(_enum(RunMode), default=RunMode.NORMAL)
    status: Mapped[RunStatus] = mapped_column(_enum(RunStatus), default=RunStatus.QUEUED)
    #: Run by the server (not the command line): a restart closes it.
    by_server: Mapped[bool] = mapped_column(default=False, server_default=false())
    #: Account status before the run took the account's lock, restored if
    #: the run is closed by a restart.
    previous_status: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    counters: Mapped[dict[str, Any]] = mapped_column(default=dict)
    #: Already masked (ES-06) before being stored.
    log: Mapped[str | None] = mapped_column(Text)
    #: Module errors only (WM-61): versions, exception type and a traceback
    #: without messages, for a bug report free of personal data.
    bug_report: Mapped[dict[str, Any] | None]


class PendingInteraction(Base):
    """A 2FA question waiting for an answer (EF-51, EF-52). Answers are never stored."""

    __tablename__ = "pending_interactions"

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), index=True
    )
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"))
    kind: Mapped[InteractionKind] = mapped_column(_enum(InteractionKind))
    prompt: Mapped[str] = mapped_column(Text)
    fields: Mapped[list[dict[str, Any]]] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)


# --------------------------------------------------------------------------- classification


class TypeMapping(Base):
    """woob document type -> Paperless document type (EF-20)."""

    __tablename__ = "type_mappings"

    woob_type: Mapped[str] = mapped_column(String(32), primary_key=True)
    paperless_document_type_id: Mapped[int]


class CustomFieldMapping(Base):
    """woob document attribute -> Paperless custom field (WM-44, EF-26, EF-27).

    ``account_id`` NULL means the global scope.
    """

    __tablename__ = "custom_field_mappings"
    __table_args__ = (
        UniqueConstraint("account_id", "source_field"),
        Index(
            "uq_custom_field_mappings_global_source_field",
            "source_field",
            unique=True,
            sqlite_where=text("account_id IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int | None] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    source_field: Mapped[str] = mapped_column(String(32))
    paperless_custom_field_id: Mapped[int]


# --------------------------------------------------------------------------- woob management


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(500), unique=True)
    kind: Mapped[RepositoryKind] = mapped_column(_enum(RepositoryKind))
    #: SHA-256 of the accepted keyring (WM-10); NULL for unsigned local repositories.
    keyring_fingerprint: Mapped[str | None] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(default=True)
    #: WM-14: when a module is in several repositories, the highest priority
    #: wins (woob: the last line of ``sources.list`` wins).
    priority: Mapped[int] = mapped_column(default=0)
    #: Time of the last index accepted.
    last_index_update: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    name: Mapped[str | None] = mapped_column(String(64))
    #: ``update`` value of the last index accepted (``YYYYmmddHHMM``); an
    #: older signed index is refused (replay of a stale index).
    index_update: Mapped[int | None] = mapped_column(BigInteger)
    index_sha256: Mapped[str | None] = mapped_column(String(64))
    #: The index says that this woob core no longer receives updates.
    obsolete: Mapped[bool] = mapped_column(default=False, server_default=false())
    last_error: Mapped[str | None] = mapped_column(Text)


class CatalogueEntry(Base):
    """One module of one repository index (WM-20), from verified bytes only."""

    __tablename__ = "catalogue_entries"
    __table_args__ = (UniqueConstraint("repository_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(32))
    capabilities: Mapped[list[str]]
    dependencies: Mapped[list[str]]
    description: Mapped[str] = mapped_column(String(500))
    maintainer: Mapped[str] = mapped_column(String(500))
    license: Mapped[str] = mapped_column(String(500))
    woob_spec: Mapped[str] = mapped_column(String(500))
    #: False when ``woob_spec`` excludes the woob core of this image (WM-02).
    compatible: Mapped[bool]


class Module(Base):
    __tablename__ = "modules"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    repository_id: Mapped[int | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="SET NULL")
    )
    installed_version: Mapped[str | None] = mapped_column(String(32))
    available_version: Mapped[str | None] = mapped_column(String(32))
    previous_version: Mapped[str | None] = mapped_column(String(32))
    update_policy: Mapped[ModuleUpdatePolicy] = mapped_column(
        _enum(ModuleUpdatePolicy), default=ModuleUpdatePolicy.INHERIT
    )
    status: Mapped[ModuleStatus] = mapped_column(
        _enum(ModuleStatus), default=ModuleStatus.NOT_INSTALLED
    )
    status_message: Mapped[str | None] = mapped_column(Text)
    installed_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    #: ``{relative path: sha256}`` of every installed file (WM-26).
    integrity_manifest: Mapped[dict[str, Any] | None]
    previous_version_archive: Mapped[str | None] = mapped_column(String(500))
    #: Parameters declared by the installed version (WM-34), read in a worker:
    #: ``{key: {kind, required, masked, choices}}``.
    config_fields: Mapped[dict[str, Any] | None]


class ModuleEvent(Base):
    """Module history (WM-27). Not a foreign key: history outlives the module.

    Repository-wide events (``keyring_rejected``) use the module name ``*``.
    """

    __tablename__ = "module_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    module: Mapped[str] = mapped_column(String(64), index=True)
    event: Mapped[ModuleEventKind] = mapped_column(_enum(ModuleEventKind))
    from_version: Mapped[str | None] = mapped_column(String(32))
    to_version: Mapped[str | None] = mapped_column(String(32))
    #: Who or what triggered it: a username, ``auto-update``, ``startup``...
    actor: Mapped[str] = mapped_column(String(150))
    details: Mapped[dict[str, Any] | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


# --------------------------------------------------------------------------- audit


class AuditLog(Base):
    """Append-only audit trail (ES-30).

    Database triggers (see the initial migration) reject any UPDATE and any
    DELETE of a row younger than the minimum retention.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(150))
    ip: Mapped[str | None] = mapped_column(String(45))
    event: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(255))
    #: Never contains a secret value.
    details: Mapped[dict[str, Any] | None]
