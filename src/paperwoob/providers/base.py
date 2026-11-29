"""Provider abstraction (spec 3.3) and the data it exchanges.

These models travel between worker processes and the main process. The main
process treats them as **untrusted input** (a module may be malicious, and the
worker runs its code): every model forbids unknown fields and bounds every
string and list, so that a hostile worker cannot exhaust memory or smuggle
unexpected data.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Final, Protocol

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from paperwoob.enums import ErrorKind, InteractionKind

MAX_ITEMS: Final = 10_000

Id = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Label = Annotated[str, StringConstraints(max_length=500)]
Text = Annotated[str, StringConstraints(max_length=4000)]
Short = Annotated[str, StringConstraints(max_length=64)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class FieldKind(StrEnum):
    """Value types declared by woob modules (WM-30)."""

    TEXT = "text"
    # A field kind, not a secret value.
    SECRET = "secret"  # noqa: S105  # nosec B105
    BOOL = "bool"
    INT = "int"
    FLOAT = "float"
    CHOICE = "choice"
    DATE = "date"
    UNKNOWN = "unknown"


class Choice(_Model):
    value: Label
    label: Label


class ConfigField(_Model):
    """One parameter declared by a module."""

    key: Id
    label: Label
    kind: FieldKind
    required: bool
    default: Text | None = None
    regexp: Text | None = None
    choices: list[Choice] | None = Field(default=None, max_length=1000)
    masked: bool = False
    transient: bool = False
    #: Essential fields are required or have no default; the others are advanced (WM-32).
    advanced: bool = False
    #: Raw woob type name, shown with a warning when the kind is unknown.
    type_name: Short = ""


class ModuleInfo(_Model):
    name: Id
    description: Text = ""
    maintainer: Label = ""
    license: Short = ""
    website: Label = ""
    capabilities: list[Short] = Field(default_factory=list, max_length=100)
    document_capable: bool = False
    accepted_document_types: list[Short] = Field(default_factory=list, max_length=100)
    fields: list[ConfigField] = Field(default_factory=list, max_length=500)


class RemoteSubscription(_Model):
    id: Id
    label: Label = ""
    subscriber: Label | None = None
    validity: dt.date | None = None
    renew_date: dt.date | None = None
    is_fake: bool = False


class RemoteDocument(_Model):
    """A document as listed by the site. Amounts are transient (ES-40)."""

    id: Id
    subscription_id: Id
    label: Label = ""
    date: dt.date | None = None
    type: Short | None = None
    format: Short | None = None
    has_file: bool = True
    number: Label | None = None
    # Invoice metadata (WM-44), forwarded to Paperless custom fields, never stored.
    total_price: Short | None = None
    currency: Short | None = None
    due_date: dt.date | None = None
    start_date: dt.date | None = None
    finish_date: dt.date | None = None


class DownloadedFile(_Model):
    #: File name inside the worker's private directory (validated by the main process).
    name: Annotated[str, StringConstraints(pattern=r"^download-\d{1,6}\.[a-z0-9]{1,8}$")]
    format: Short
    size: int = Field(ge=0)
    converted_to_pdf: bool = False


class CheckResult(_Model):
    valid: bool
    message: Text | None = None


class Question(_Model):
    """A pending interaction (EF-51): fields to fill or a validation in an app."""

    kind: InteractionKind
    prompt: Text = ""
    fields: list[ConfigField] = Field(default_factory=list, max_length=20)
    medium_label: Label | None = None


class ProviderError(Exception):
    """Errors of a provider, independent from woob (spec section 10)."""

    def __init__(
        self,
        kind: ErrorKind,
        message: str = "",
        *,
        exception: str = "",
        traceback: list[str] | None = None,
        bad_fields: list[str] | None = None,
    ) -> None:
        super().__init__(message or kind.value)
        self.kind = kind
        self.message = message
        self.exception = exception
        self.traceback = traceback
        self.bad_fields = bad_fields


class InteractionRequired(Exception):  # noqa: N818 - control flow, not an error
    """Raised by a provider when a human must answer (interactive mode only)."""

    def __init__(self, question: Question) -> None:
        super().__init__(question.kind.value)
        self.question = question


class Provider(Protocol):
    """A source of documents. Implementations always run inside a worker."""

    def describe_config(self, module: str) -> ModuleInfo: ...

    def check_credentials(self) -> CheckResult: ...

    def list_subscriptions(self) -> list[RemoteSubscription]: ...

    def list_documents(
        self, subscription_id: str, types: set[str] | None
    ) -> Iterable[RemoteDocument]: ...

    def download(
        self, subscription_id: str, document_id: str, prefer_pdf: bool, destination: Path
    ) -> DownloadedFile: ...

    def submit_interaction(self, answers: dict[str, str]) -> None: ...

    def close(self) -> dict[str, Any]: ...
