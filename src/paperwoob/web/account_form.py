"""The account form generated from a module's declared parameters (WM-30..33).

The main process only checks what does not require module code: presence of
required values, numbers, booleans and choices. The module's own rules
(regular expressions included) are applied by ``workers.validate``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import date
from typing import Final

from paperwoob.accounts import SECRET_MODE_ASK, SECRET_MODE_STORED
from paperwoob.enums import InitialImportMode
from paperwoob.messages import N_
from paperwoob.providers.base import ConfigField, FieldKind, ModuleInfo
from paperwoob.web.forms import FormData

PARAM_PREFIX: Final = "p-"
MODE_PREFIX: Final = "mode-"
_TRUE: Final = frozenset({"on", "true", "1", "yes"})


@dataclass(slots=True)
class FieldView:
    spec: ConfigField
    value: str = ""
    #: A secret already known (stored, or typed earlier in this form).
    is_set: bool = False
    mode: str = SECRET_MODE_STORED
    error: str = ""

    @property
    def name(self) -> str:
        return PARAM_PREFIX + self.spec.key

    @property
    def mode_name(self) -> str:
        return MODE_PREFIX + self.spec.key


@dataclass(slots=True)
class Submission:
    params: dict[str, str] = field(default_factory=dict)
    modes: dict[str, str] = field(default_factory=dict)
    #: Secrets typed in this request (kept in the draft for the next step).
    typed_secrets: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


def visible_fields(info: ModuleInfo) -> list[ConfigField]:
    """WM-31: transient values (OTP...) never appear in the form."""
    return [f for f in info.fields if not f.transient]


def _check_value(spec: ConfigField, value: str) -> str:
    """Return an error message id, or ""."""
    if spec.kind is FieldKind.INT:
        try:
            int(value)
        except ValueError:
            return N_("Enter a whole number.")
    elif spec.kind is FieldKind.FLOAT:
        try:
            number = float(value)
        except ValueError:
            return N_("Enter a number.")
        if not math.isfinite(number):
            return N_("Enter a number.")
    elif spec.kind is FieldKind.CHOICE and spec.choices:
        if value not in {c.value for c in spec.choices}:
            return N_("Choose one of the proposed values.")
    elif spec.kind is FieldKind.DATE:
        try:
            date.fromisoformat(value)
        except ValueError:
            return N_("Enter a date.")
    return ""


def parse(
    info: ModuleInfo,
    form: FormData,
    *,
    known_secrets: dict[str, str],
    previous: dict[str, str] | None = None,
) -> Submission:
    """Read the submitted parameters.

    ``known_secrets`` are secrets typed earlier (draft) or stored (edition):
    an empty secret field keeps them (EF-11: they are never sent back)."""
    result = Submission()
    previous = previous or {}
    for spec in visible_fields(info):
        key = spec.key
        raw = form.get(PARAM_PREFIX + key)[:4000]
        if spec.kind is FieldKind.BOOL:
            result.params[key] = "true" if raw.lower() in _TRUE else "false"
            continue
        if spec.masked:
            mode = form.get(MODE_PREFIX + key, SECRET_MODE_STORED)
            result.modes[key] = (
                mode if mode in {SECRET_MODE_STORED, SECRET_MODE_ASK} else (SECRET_MODE_STORED)
            )
            if raw:
                result.typed_secrets[key] = raw
            value = raw or known_secrets.get(key, "")
            if value:
                result.params[key] = value
            elif spec.required and result.modes[key] == SECRET_MODE_STORED:
                result.errors[key] = N_("This field is required.")
            continue
        value = raw.strip()
        if not value:
            if spec.required and spec.default in {None, ""}:
                result.errors[key] = N_("This field is required.")
            elif spec.default not in {None, ""} and key not in previous:
                value = str(spec.default)
        if value:
            error = _check_value(spec, value)
            if error:
                result.errors[key] = error
            result.params[key] = value
    return result


def views(
    info: ModuleInfo,
    *,
    values: dict[str, str],
    secrets_set: set[str],
    modes: dict[str, str],
    errors: dict[str, str],
) -> tuple[list[FieldView], list[FieldView]]:
    """Essential and advanced field views (WM-32). Secrets carry no value."""
    essential: list[FieldView] = []
    advanced: list[FieldView] = []
    for spec in visible_fields(info):
        view = FieldView(
            spec=spec,
            value="" if spec.masked else values.get(spec.key, spec.default or ""),
            is_set=spec.masked and spec.key in secrets_set,
            mode=modes.get(spec.key, SECRET_MODE_STORED),
            error=errors.get(spec.key, ""),
        )
        (advanced if spec.advanced and not spec.masked else essential).append(view)
    return essential, advanced


@dataclass(slots=True)
class ImportChoice:
    mode: InitialImportMode
    since: date | None
    error: str = ""


def parse_initial_import(form: FormData) -> ImportChoice:
    """EF-33: all history, since a date, or only new documents."""
    try:
        mode = InitialImportMode(form.get("initial_import", InitialImportMode.ALL.value))
    except ValueError:
        mode = InitialImportMode.ALL
    since = None
    if mode is InitialImportMode.SINCE:
        try:
            since = date.fromisoformat(form.get("since"))
        except ValueError:
            return ImportChoice(mode, None, N_("Enter the date from which to import."))
    return ImportChoice(mode, since)


def parse_doc_types(form: FormData, offered: list[str]) -> list[str] | None:
    """Selected document types; None means every type (no filter)."""
    selected = [t for t in form.getlist("doc_types") if t in offered]
    if not offered or set(selected) == set(offered):
        return None
    return selected
