"""Classification of documents in Paperless (EF-20 to EF-27, WM-44, ES-29).

Precedence: global type table (EF-20), then the account (EF-21), then the
subscription override. The system tag and the optional year tag are always
added (EF-25).

Title templates are user input evaluated against data coming from websites:
they go through a restricted formatter. Only the variables of EF-23 exist,
attribute/index access and conversions are impossible, and only ``{date}``
accepts a format specification, limited to safe ``strftime`` directives.
``str.format`` and Jinja are never applied to user text (ES-29).
"""

from __future__ import annotations

import re
import string
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from paperwoob.providers.base import RemoteDocument

# EF-23 default; the en dash is intended.
DEFAULT_TITLE_TEMPLATE: Final = "{account} – {label}"  # noqa: RUF001
TITLE_VARIABLES: Final = frozenset(
    {"account", "subscription", "label", "date", "type", "number", "id"}
)
#: Paperless limits titles to 128 characters.
MAX_TITLE: Final = 128
MAX_TEMPLATE: Final = 200
_DATE_SPEC_RE: Final = re.compile(r"^(?:%[aAbBdHjmMpSyYuVGeIUWz%]|[ ._/,:\-'A-Za-z0-9])*\Z")

#: woob ``DocumentTypes`` values (EF-20), as found in woob 3.7.
WOOB_DOCUMENT_TYPES: Final = (
    "bill",
    "payslip",
    "statement",
    "contract",
    "certificate",
    "notice",
    "report",
    "RIB",
    "kiid",
    "identity",
    "other",
)

#: woob document attributes that may feed Paperless custom fields (WM-44, EF-27).
CUSTOM_FIELD_SOURCES: Final = (
    "total_price",
    "due_date",
    "number",
    "start_date",
    "finish_date",
    "source_id",
)


class TemplateError(ValueError):
    """The title template is not acceptable; the message is safe to display."""


def validate_template(template: str) -> list[tuple[str, str | None, str | None]]:
    """Parse and validate a title template. Returns (literal, field, spec) parts."""
    if len(template) > MAX_TEMPLATE:
        raise TemplateError(f"the template is longer than {MAX_TEMPLATE} characters")
    parts: list[tuple[str, str | None, str | None]] = []
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError as exc:
        raise TemplateError(f"invalid template: {exc}") from None
    for literal, name, spec, conversion in parsed:
        if name is None:
            parts.append((literal, None, None))
            continue
        if name not in TITLE_VARIABLES:
            allowed = ", ".join("{" + v + "}" for v in sorted(TITLE_VARIABLES))
            raise TemplateError(f"unknown variable {{{name}}} (allowed: {allowed})")
        if conversion:
            raise TemplateError("conversions such as !r are not allowed")
        if spec:
            if name != "date":
                raise TemplateError(f"only {{date}} accepts a format, not {{{name}}}")
            if "{" in spec or not _DATE_SPEC_RE.match(spec) or len(spec) > 40:
                raise TemplateError(f"unsupported date format {spec!r}")
        parts.append((literal, name, spec or None))
    return parts


def _clean(text: str) -> str:
    """No control characters in titles (they come from websites)."""
    return "".join(ch for ch in text if not unicodedata.category(ch).startswith("C"))


def render_title(template: str, values: dict[str, Any]) -> str:
    """Evaluate a validated template without ``str.format`` on user input."""
    out: list[str] = []
    for literal, name, spec in validate_template(template):
        out.append(literal)
        if name is None:
            continue
        value = values.get(name)
        if value is None:
            continue
        if name == "date" and isinstance(value, date):
            out.append(value.strftime(spec) if spec else value.isoformat())
        else:
            out.append(str(value))
    title = " ".join(_clean("".join(out)).split())
    return title[:MAX_TITLE].rstrip() or "Document"


def title_values(*, account: str, subscription: str, document: RemoteDocument) -> dict[str, Any]:
    return {
        "account": account,
        "subscription": subscription,
        "label": document.label,
        "date": document.date,
        "type": document.type,
        "number": document.number,
        "id": document.id,
    }


# --------------------------------------------------------------------------- mapping


class Mapping(BaseModel):
    """Classification stored on an account or a subscription (ids are Paperless ids)."""

    model_config = ConfigDict(extra="ignore")

    correspondent: int | None = None
    document_type: int | None = None
    storage_path: int | None = None
    tags: list[int] | None = Field(default=None, max_length=100)
    title: str | None = Field(default=None, max_length=MAX_TEMPLATE)


@dataclass(frozen=True, slots=True)
class Classification:
    correspondent: int | None = None
    document_type: int | None = None
    storage_path: int | None = None
    tags: tuple[int, ...] = ()
    title_template: str = DEFAULT_TITLE_TEMPLATE


def merge(
    *,
    type_table: dict[str, int],
    doc_type: str | None,
    account: Mapping,
    subscription: Mapping | None,
    extra_tags: tuple[int, ...] = (),
) -> Classification:
    """Global type table < account < subscription; system/year tags always added."""
    layers = [account, *([subscription] if subscription else [])]
    document_type = type_table.get(doc_type) if doc_type else None
    correspondent = storage_path = None
    tags: list[int] = []
    title = DEFAULT_TITLE_TEMPLATE
    for layer in layers:
        if layer.correspondent is not None:
            correspondent = layer.correspondent
        if layer.document_type is not None:
            document_type = layer.document_type
        if layer.storage_path is not None:
            storage_path = layer.storage_path
        if layer.tags is not None:
            tags = list(layer.tags)
        if layer.title:
            title = layer.title
    all_tags = tuple(dict.fromkeys([*tags, *extra_tags]))
    return Classification(correspondent, document_type, storage_path, all_tags, title)


# --------------------------------------------------------------------------- custom fields


@dataclass(frozen=True, slots=True)
class FieldTarget:
    id: int
    data_type: str


@dataclass(slots=True)
class CustomFieldValues:
    values: dict[int, Any] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)


def _source_value(source: str, document: RemoteDocument, source_id: str) -> Any:
    return {
        "total_price": document.total_price,
        "due_date": document.due_date,
        "number": document.number,
        "start_date": document.start_date,
        "finish_date": document.finish_date,
        "source_id": source_id,
    }.get(source)


#: Paperless limits: monetary values have at most 12 digits, integers are 32-bit.
_MAX_MONETARY: Final = Decimal("9999999999.99")
_INT32: Final = (-(2**31), 2**31 - 1)


def _decimal(value: Any) -> Decimal | None:
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    return number if number.is_finite() else None


def _convert(value: Any, data_type: str, currency: str | None) -> Any:  # noqa: PLR0911
    """Convert to the value format Paperless validates for each field type.

    Values come from websites: anything Paperless would refuse is skipped, so
    that one odd value never makes the whole document fail.
    """
    if data_type == "monetary":
        number = _decimal(value)
        if number is None or abs(number) > _MAX_MONETARY:
            return None
        amount = number.quantize(Decimal("0.01"))
        code = (currency or "").upper()
        return f"{code}{amount}" if re.fullmatch(r"[A-Z]{3}", code) else str(amount)
    if data_type == "date":
        if isinstance(value, date):
            return value.isoformat()
        return None
    if data_type in {"string", "longtext"}:
        text = _clean(str(value))
        return text[:128] if data_type == "string" else text[:4000]
    if data_type == "integer":
        number = _decimal(value)
        if number is None or not _INT32[0] <= number <= _INT32[1]:
            return None
        return int(number)
    if data_type == "float":
        number = _decimal(value)
        return None if number is None or abs(number) > Decimal("1e15") else float(number)
    return None


def custom_field_values(
    mappings: dict[str, FieldTarget], document: RemoteDocument, source_id: str
) -> CustomFieldValues:
    """Values sent to Paperless; they are never stored by paperwoob (ES-40)."""
    result = CustomFieldValues()
    for source, target in mappings.items():
        raw = _source_value(source, document, source_id)
        if raw is None or raw == "":
            continue
        converted = _convert(raw, target.data_type, document.currency)
        if converted is None:
            result.skipped.append(source)
            continue
        result.values[target.id] = converted
    return result
