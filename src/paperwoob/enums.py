"""Domain enumerations stored in the database (spec sections 5 and 9).

They are stored as plain strings (no database-level constraint) so that a new
value only needs a code change; validation happens on the Python side.
"""

from enum import StrEnum


class AccountStatus(StrEnum):
    """EF-14."""

    NEW = "new"
    OK = "ok"
    SYNCING = "syncing"
    LOGIN_REQUIRED = "login_required"
    ACTION_NEEDED = "action_needed"
    INVALID_CREDENTIALS = "invalid_credentials"
    CONFIG_REVIEW = "config_review"
    MODULE_ERROR = "module_error"
    MODULE_TAMPERED = "module_tampered"
    DISABLED = "disabled"


class InitialImportMode(StrEnum):
    """EF-33."""

    ALL = "all"
    SINCE = "since"
    NEW_ONLY = "new_only"


class DocumentStatus(StrEnum):
    """Spec section 9, document life cycle."""

    DISCOVERED = "discovered"
    DOWNLOADED = "downloaded"
    UPLOADED = "uploaded"
    IMPORTED = "imported"
    IMPORTED_DUPLICATE = "imported_duplicate"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    FAILED_TRANSIENT = "failed_transient"
    FAILED_PERMANENT = "failed_permanent"


class ErrorKind(StrEnum):
    """Internal error categories, independent of woob (spec section 10)."""

    INVALID_CREDENTIALS = "invalid_credentials"
    ACTION_NEEDED = "action_needed"
    INTERACTION_REQUIRED = "interaction_required"
    CAPTCHA = "captcha"
    SITE_UNAVAILABLE = "site_unavailable"
    MODULE_ERROR = "module_error"
    WORKER_FAILURE = "worker_failure"
    MODULE_TAMPERED = "module_tampered"
    REPOSITORY_UNTRUSTED = "repository_untrusted"
    CONFIG_REVIEW = "config_review"
    PAPERLESS_UNREACHABLE = "paperless_unreachable"
    PAPERLESS_AUTH = "paperless_auth"
    #: Paperless refused one document (validation error, failed consumption).
    PAPERLESS_REJECTED = "paperless_rejected"
    UNSUPPORTED_FORMAT = "unsupported_format"


class RunTrigger(StrEnum):
    SCHEDULE = "schedule"
    MANUAL = "manual"
    API = "api"


class RunMode(StrEnum):
    NORMAL = "normal"
    DRY_RUN = "dry_run"
    DIAGNOSTIC = "diagnostic"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_INTERACTION = "waiting_interaction"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class InteractionKind(StrEnum):
    """EF-51."""

    FIELDS = "fields"
    APP_VALIDATION = "app_validation"


class RepositoryKind(StrEnum):
    """WM-11 / WM-13."""

    SIGNED = "signed"
    LOCAL_UNSIGNED = "local_unsigned"


class ModuleUpdatePolicy(StrEnum):
    """WM-23, per module."""

    INHERIT = "inherit"
    AUTO = "auto"
    NOTIFY = "notify"
    FROZEN = "frozen"


class ModuleStatus(StrEnum):
    """WM-20."""

    NOT_INSTALLED = "not_installed"
    UP_TO_DATE = "up_to_date"
    UPDATE_AVAILABLE = "update_available"
    TAMPERED = "tampered"
    ERROR = "error"


class ModuleEventKind(StrEnum):
    """WM-27."""

    INSTALL = "install"
    UPDATE = "update"
    ROLLBACK = "rollback"
    REMOVE = "remove"
    INTEGRITY_FAILURE = "integrity_failure"
    KEYRING_REJECTED = "keyring_rejected"


class ApiTokenScope(StrEnum):
    """EF-81: ``sync`` is the only scope in v1."""

    SYNC = "sync"
