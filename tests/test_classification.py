from __future__ import annotations

from datetime import date

import pytest

from paperwoob.classification import (
    DEFAULT_TITLE_TEMPLATE,
    FieldTarget,
    Mapping,
    TemplateError,
    custom_field_values,
    merge,
    render_title,
    validate_template,
)
from paperwoob.providers.base import RemoteDocument

DOC = RemoteDocument(
    id="inv-42",
    subscription_id="line-1",
    label="Facture mobile",
    date=date(2026, 10, 1),
    type="bill",
    number="F-0042",
    total_price="42.5",
    currency="EUR",
    due_date=date(2026, 10, 15),
)
VALUES = {
    "account": "Phone",
    "subscription": "Line 1",
    "label": DOC.label,
    "date": DOC.date,
    "type": DOC.type,
    "number": DOC.number,
    "id": DOC.id,
}


# --------------------------------------------------------------------------- templates (ES-29)


@pytest.mark.parametrize(
    "template",
    [
        "{label.__class__}",
        "{label.__class__.__mro__}",
        "{label[0]}",
        "{0}",
        "{}",
        "{label!r}",
        "{secret}",
        "{date:{label}}",
        "{label:>200}",
        "{date:%Y%%}{",
        "x" * 201,
    ],
)
def test_dangerous_templates_are_refused(template: str) -> None:
    with pytest.raises(TemplateError):
        validate_template(template)


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        (DEFAULT_TITLE_TEMPLATE, "Phone – Facture mobile"),
        ("{date:%Y-%m} {label}", "2026-10 Facture mobile"),
        ("{date}", "2026-10-01"),
        ("{subscription}/{type}/{number}/{id}", "Line 1/bill/F-0042/inv-42"),
        ("{{literal}} {label}", "{literal} Facture mobile"),
        ("{date:%d %B %Y}", "01 October 2026"),
    ],
)
def test_render_title(template: str, expected: str) -> None:
    assert render_title(template, VALUES) == expected


def test_render_title_cleans_and_bounds() -> None:
    values = {**VALUES, "label": "evil\x1b[31m\n\tlabel " + "x" * 300}
    title = render_title("{label}", values)
    assert "\x1b" not in title and "\n" not in title
    assert len(title) == 128


def test_render_title_missing_values() -> None:
    assert render_title("{number}", {**VALUES, "number": None}) == "Document"


def test_untrusted_label_is_never_formatted() -> None:
    """A label containing braces is inserted verbatim, never evaluated."""
    values = {**VALUES, "label": "{account.__class__} {0}"}
    assert render_title("{label}", values) == "{account.__class__} {0}"


# --------------------------------------------------------------------------- merge (EF-20, EF-21)


def test_merge_precedence() -> None:
    result = merge(
        type_table={"bill": 3},
        doc_type="bill",
        account=Mapping(correspondent=7, tags=[1, 2], title="{label}"),
        subscription=Mapping(tags=[5], storage_path=9),
        extra_tags=(100, 5),
    )
    assert result.document_type == 3  # from the global table
    assert result.correspondent == 7
    assert result.storage_path == 9
    assert result.tags == (5, 100)  # subscription replaces the account tags; system tag added
    assert result.title_template == "{label}"


def test_account_type_overrides_table() -> None:
    result = merge(
        type_table={"bill": 3}, doc_type="bill", account=Mapping(document_type=8), subscription=None
    )
    assert result.document_type == 8
    assert result.title_template == DEFAULT_TITLE_TEMPLATE


def test_mapping_ignores_unknown_keys() -> None:
    assert Mapping.model_validate({"correspondent": 1, "evil": "x"}).correspondent == 1


# ------------------------------------------------------------ custom fields (WM-44, EF-26, EF-27)


def test_custom_field_conversion() -> None:
    mappings = {
        "total_price": FieldTarget(1, "monetary"),
        "due_date": FieldTarget(2, "date"),
        "number": FieldTarget(3, "string"),
        "source_id": FieldTarget(4, "string"),
        "start_date": FieldTarget(5, "date"),  # absent: not sent
    }
    result = custom_field_values(mappings, DOC, "fake:1:line-1:inv-42")
    assert result.values == {1: "EUR42.50", 2: "2026-10-15", 3: "F-0042", 4: "fake:1:line-1:inv-42"}
    assert result.skipped == []


def test_monetary_without_valid_currency() -> None:
    doc = DOC.model_copy(update={"currency": "€"})
    result = custom_field_values({"total_price": FieldTarget(1, "monetary")}, doc, "x")
    assert result.values == {1: "42.50"}


def test_unsupported_field_type_is_skipped() -> None:
    result = custom_field_values({"number": FieldTarget(1, "select")}, DOC, "x")
    assert result.values == {} and result.skipped == ["number"]


def test_integer_conversion() -> None:
    result = custom_field_values({"total_price": FieldTarget(1, "integer")}, DOC, "x")
    assert result.values == {1: 42}


@pytest.mark.parametrize(
    ("data_type", "raw"),
    [
        ("monetary", "NaN"),
        ("monetary", "Infinity"),
        ("monetary", "123456789012.00"),
        ("integer", "1e100"),
        ("integer", "abc"),
        ("float", "1e300"),
    ],
)
def test_values_paperless_would_refuse_are_skipped(data_type: str, raw: str) -> None:
    doc = DOC.model_copy(update={"total_price": raw})
    result = custom_field_values({"total_price": FieldTarget(1, data_type)}, doc, "x")
    assert result.values == {} and result.skipped == ["total_price"]
