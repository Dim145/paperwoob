"""Interface translations: English source, French catalog (spec 3.2, EF-65)."""

from __future__ import annotations

import html
import re
import string
from datetime import UTC, date, datetime

from i18n_extract import TEMPLATES, message_ids
from paperwoob.web.i18n import Translator, catalog

_FIELD = re.compile(r"\{[^{}]*\}")


def _fields(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def test_every_message_has_a_french_translation() -> None:
    french = catalog("fr")
    missing = sorted(m for m in message_ids() if m not in french)
    assert not missing, "missing French translations:\n" + "\n".join(missing)


def test_translations_keep_the_placeholders() -> None:
    for key, value in catalog("fr").items():
        sources = key.split("|") if isinstance(value, list) else [key]
        targets = value if isinstance(value, list) else [value]
        assert len(sources) == len(targets), key
        for source, target in zip(sources, targets, strict=True):
            assert _FIELD.findall(source) == _FIELD.findall(target) or _fields(source) == _fields(
                target
            ), key


def test_plural_rules() -> None:
    en = Translator.for_language("en")
    fr = Translator.for_language("fr")
    assert en.ngettext("{count} subscription", "{count} subscriptions", 0) == "0 subscriptions"
    assert fr.ngettext("{count} subscription", "{count} subscriptions", 0) == "0 abonnement"
    assert fr.ngettext("{count} subscription", "{count} subscriptions", 2) == "2 abonnements"


def test_unknown_language_falls_back_to_english() -> None:
    assert Translator.for_language("xx").gettext("Dashboard") == "Dashboard"
    assert Translator.for_language(None).lang == "en"


def test_dates() -> None:
    fr = Translator.for_language("fr", "Europe/Paris")
    en = Translator.for_language("en", "UTC")
    moment = datetime(2026, 11, 30, 5, 4, tzinfo=UTC)
    assert fr.time_of(moment) == "6 h 04"
    assert en.time_of(moment) == "05:04"
    assert fr.long_date(date(2026, 11, 30)) == "30 novembre 2026"
    assert fr.day(None) == "—"
    assert "nov." in fr.day(moment)


_JINJA = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", re.S)
_TAG = re.compile(r"<[^>]*>", re.S)
_VISIBLE_ATTRIBUTE = re.compile(r'\b(aria-label|alt|placeholder|title)="([^"]*)"')
_WORD = re.compile(r"[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ'’-]+")
#: Text that is the same in every language.
_UNTRANSLATED_ON_PURPOSE = {
    "paperwoob",  # the product name
    "inert",  # attribute values written as block content
    "wide",
    'docker compose logs paperwoob | grep "installation token"',  # a command
    "http://webserver:8000",  # address examples
    "https://paperless.example.org",
    "ntfys://ntfy.example.org/paperwoob",
}


def test_templates_have_no_untranslated_text() -> None:
    """Every visible text of a template goes through ``_()``."""
    found = []
    for path in sorted(TEMPLATES.rglob("*.html")):
        source = _JINJA.sub("§", path.read_text("utf-8"))
        texts = [value for _, value in _VISIBLE_ATTRIBUTE.findall(source)]
        texts += html.unescape(_TAG.sub("\n", source)).splitlines()
        for raw in texts:
            text = raw.replace("§", " ").replace("·", " ").strip()
            if _WORD.search(text) and text not in _UNTRANSLATED_ON_PURPOSE:
                found.append(f"{path.relative_to(TEMPLATES)}: {text}")
    assert not found, found
