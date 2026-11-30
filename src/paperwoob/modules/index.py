"""Parsing of a verified ``modules.list`` (WM-20, WM-02).

Format verified in woob 3.7 (``docs/woob-notes.md``): an INI file whose
``DEFAULT`` section describes the repository and whose other sections are
modules. The bytes reach this parser only after their signature has been
checked, but parsing stays defensive: sizes are bounded, every value is
validated, and a malformed module section is skipped and reported instead of
being trusted.
"""

from __future__ import annotations

import configparser
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from paperwoob.module_paths import MODULE_NAME_RE

MAX_MODULES: Final = 2000
MAX_TEXT: Final = 500
MAX_LIST: Final = 50

_STAMP_RE: Final = re.compile(r"^\d{12}\Z")
#: Capability class names; the index also lists base classes (``BasePasteModule``).
_CAPABILITY_RE: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}\Z")


class IndexFormatError(ValueError):
    """The index cannot be used at all."""


@dataclass(frozen=True, slots=True)
class IndexEntry:
    name: str
    version: str
    capabilities: tuple[str, ...]
    dependencies: tuple[str, ...]
    description: str
    maintainer: str
    license: str
    woob_spec: str
    #: False when ``woob_spec`` excludes the running woob core (WM-02).
    compatible: bool


@dataclass(frozen=True, slots=True)
class ParsedIndex:
    name: str
    update: int
    maintainer: str
    signed: bool
    key_update: int
    obsolete: bool
    entries: tuple[IndexEntry, ...]
    #: Sections ignored because a value is invalid.
    skipped: tuple[str, ...]


def clean_text(value: str, limit: int = MAX_TEXT) -> str:
    """Single line, no control characters, bounded length."""
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in value)
    return " ".join(text.split())[:limit]


def _stamp(value: str, what: str) -> int:
    if not _STAMP_RE.match(value.strip()):
        raise ValueError(f"{what} must be a YYYYmmddHHMM timestamp")
    return int(value)


def _flag(value: str, what: str) -> bool:
    if value.strip() not in {"0", "1"}:
        raise ValueError(f"{what} must be 0 or 1")
    return value.strip() == "1"


def _words(value: str, pattern: re.Pattern[str], what: str) -> tuple[str, ...]:
    words = value.split()
    if len(words) > MAX_LIST or not all(pattern.match(word) for word in words):
        raise ValueError(f"invalid {what}")
    return tuple(dict.fromkeys(words))


def is_compatible(woob_spec: str, core_version: str) -> bool:
    """Same rule as woob's installer: the core version must be in the spec."""
    return Version(core_version) in SpecifierSet(woob_spec)


def _entry(name: str, items: Mapping[str, str], core_version: str) -> IndexEntry:
    if not MODULE_NAME_RE.match(name):
        raise ValueError("invalid module name")
    spec = items.get("woob_spec", "").strip()
    if len(spec) > MAX_TEXT:
        raise ValueError("woob_spec too long")
    try:
        compatible = is_compatible(spec, core_version)
    except InvalidSpecifier:
        raise ValueError("invalid woob_spec") from None
    dependencies = _words(items.get("dependencies", ""), MODULE_NAME_RE, "dependencies")
    if name in dependencies:
        raise ValueError("a module cannot depend on itself")
    return IndexEntry(
        name=name,
        version=str(_stamp(items.get("version", ""), "version")),
        capabilities=_words(items.get("capabilities", ""), _CAPABILITY_RE, "capabilities"),
        dependencies=dependencies,
        description=clean_text(items.get("description", "")),
        maintainer=clean_text(items.get("maintainer", "")),
        license=clean_text(items.get("license", "")),
        woob_spec=spec,
        compatible=compatible,
    )


def parse_index(data: bytes, core_version: str) -> ParsedIndex:
    try:
        Version(core_version)
        text = data.decode("utf-8")
    except (InvalidVersion, UnicodeDecodeError) as exc:
        raise IndexFormatError(f"unreadable index ({exc})") from None
    parser = configparser.RawConfigParser(strict=True, interpolation=None)
    try:
        parser.read_string(text, source="modules.list")
    except configparser.Error as exc:
        raise IndexFormatError(f"malformed index ({type(exc).__name__})") from None
    sections = parser.sections()
    if len(sections) > MAX_MODULES:
        raise IndexFormatError(f"more than {MAX_MODULES} modules in the index")
    defaults = parser.defaults()
    try:
        name = clean_text(defaults["name"], 64)
        update = _stamp(defaults["update"], "update")
        maintainer = clean_text(defaults.get("maintainer", ""))
        signed = _flag(defaults.get("signed", "0"), "signed")
        key_update = int(defaults.get("key_update", "0") or "0")
        obsolete = _flag(defaults.get("obsolete", "0"), "obsolete")
    except KeyError as exc:
        raise IndexFormatError(f"missing repository parameter {exc}") from None
    except ValueError as exc:
        raise IndexFormatError(f"invalid repository parameter ({exc})") from None
    if not name:
        raise IndexFormatError("the repository has no name")

    entries: list[IndexEntry] = []
    skipped: list[str] = []
    for section in sections:
        try:
            entries.append(_entry(section, parser[section], core_version))
        except ValueError:
            skipped.append(clean_text(section, 64))
    return ParsedIndex(
        name=name,
        update=update,
        maintainer=maintainer,
        signed=signed,
        key_update=key_update,
        obsolete=obsolete,
        entries=tuple(entries),
        skipped=tuple(skipped),
    )
