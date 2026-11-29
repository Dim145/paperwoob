"""Interface translations: English (default, the source text) and French.

Messages are written in English in the templates and the code, and looked up
in ``locales/<lang>.json``. A missing translation falls back to English. The
catalogs are trusted files shipped with paperwoob; values substituted into a
message are escaped by Jinja2 like any other text (ES-28).

Plural forms are stored under the key ``"<singular>|<plural>"`` as a list.
Dates are formatted here rather than with a locale library (one dependency
less): only English and French are supported.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from functools import cache
from importlib import resources
from typing import Any, Final
from zoneinfo import ZoneInfo

LANGUAGES: Final = {"en": "English", "fr": "Français"}
DEFAULT_LANGUAGE: Final = "en"

_MONTHS: Final = {
    "en": ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
    "fr": [
        "janv.",
        "févr.",
        "mars",
        "avr.",
        "mai",
        "juin",
        "juil.",
        "août",
        "sept.",
        "oct.",
        "nov.",
        "déc.",
    ],
}
_MONTHS_LONG: Final = {
    "en": [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ],
    "fr": [
        "janvier",
        "février",
        "mars",
        "avril",
        "mai",
        "juin",
        "juillet",
        "août",
        "septembre",
        "octobre",
        "novembre",
        "décembre",
    ],
}
_DAYS: Final = {
    "en": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
    "fr": ["Lun.", "Mar.", "Mer.", "Jeu.", "Ven.", "Sam.", "Dim."],
}


_DAYS_LONG: Final = {
    "en": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
    "fr": ["Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"],
}


@cache
def catalog(lang: str) -> dict[str, Any]:
    if lang == DEFAULT_LANGUAGE or lang not in LANGUAGES:
        return {}
    data = resources.files("paperwoob.web").joinpath(f"locales/{lang}.json").read_text("utf-8")
    loaded = json.loads(data)
    if not isinstance(loaded, dict):
        raise ValueError(f"invalid catalog for {lang}")
    return loaded


def normalise_language(value: str | None) -> str:
    return value if value in LANGUAGES else DEFAULT_LANGUAGE


@dataclass(frozen=True, slots=True)
class Translator:
    lang: str
    timezone: ZoneInfo

    @classmethod
    def for_language(cls, lang: str | None, timezone: str = "UTC") -> Translator:
        return cls(normalise_language(lang), ZoneInfo(timezone))

    # ------------------------------------------------------------------ messages

    def gettext(self, message: str, /, **values: Any) -> str:
        text = catalog(self.lang).get(message, message)
        if not isinstance(text, str):
            text = message
        return text.format(**values) if values else text

    def ngettext(self, singular: str, plural: str, count: int, /, **values: Any) -> str:
        forms = catalog(self.lang).get(f"{singular}|{plural}")
        if isinstance(forms, list) and len(forms) == 2:
            singular, plural = forms
        # French uses the singular for 0 and 1, English only for 1.
        one = count in {0, 1} if self.lang == "fr" else count == 1
        return (singular if one else plural).format(count=count, **values)

    # ------------------------------------------------------------------ dates

    def _local(self, value: datetime) -> datetime:
        return value.astimezone(self.timezone)

    def time_of(self, value: datetime) -> str:
        local = self._local(value)
        if self.lang == "fr":
            return f"{local.hour} h {local.minute:02d}"
        return f"{local.hour:02d}:{local.minute:02d}"

    def day(self, value: date | datetime | None, *, weekday: bool = False) -> str:
        if value is None:
            return "—"
        if isinstance(value, datetime):
            value = self._local(value).date()
        month = _MONTHS[self.lang][value.month - 1]
        text = f"{value.day} {month}"
        if value.year != datetime.now(self.timezone).year:
            text += f" {value.year}"
        if weekday:
            text = f"{_DAYS[self.lang][value.weekday()]} {text}"
        return text

    def long_date(self, value: date | datetime, *, weekday: bool = False, year: bool = True) -> str:
        if isinstance(value, datetime):
            value = self._local(value).date()
        text = f"{value.day} {_MONTHS_LONG[self.lang][value.month - 1]}"
        if year:
            text += f" {value.year}"
        if weekday:
            text = f"{_DAYS_LONG[self.lang][value.weekday()]} {text}"
        return text

    def moment(self, value: datetime | None) -> str:
        if value is None:
            return "—"
        return f"{self.day(value, weekday=True)}, {self.time_of(value)}"

    def relative(self, value: datetime | None, now: datetime) -> str:
        """Short relative wording for recent events ("today, 9:14")."""
        if value is None:
            return "—"
        local, today = self._local(value).date(), self._local(now).date()
        if local == today:
            return self.gettext("Today, {time}", time=self.time_of(value))
        if local == today - timedelta(days=1):
            return self.gettext("Yesterday, {time}", time=self.time_of(value))
        return f"{self.day(value)}, {self.time_of(value)}"
