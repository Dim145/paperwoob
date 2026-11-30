"""Cron expressions with crontab semantics on APScheduler 3 (EF-30).

Verified in APScheduler 3.11: ``CronTrigger(jitter=n)`` delays each fire
time by ``random.uniform(0, n)`` seconds (``BaseTrigger._apply_jitter``),
the random delay EF-38 asks for. Its day-of-week numbers start on Monday = 0,
unlike crontab (``from_crontab`` warns about it: ``0 6 * * 1`` would fire on
Tuesdays), so the day-of-week field is converted to day names first.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final
from zoneinfo import ZoneInfo

from apscheduler.triggers.cron import CronTrigger

_DAY_NAMES: Final = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def _crontab_day(token: str) -> int:
    """0 to 7 as written (0 and 7 are Sunday); names give 0 to 6."""
    token = token.strip().lower()
    if token[:3] in _DAY_NAMES and token.isalpha():
        return _DAY_NAMES.index(token[:3])
    if not token.isdigit() or not 0 <= int(token) <= 7:
        raise ValueError(f"invalid day of the week {token!r}")
    return int(token)


def _days_of_week(field: str) -> str:
    """crontab day-of-week field → APScheduler 3 names.

    APScheduler 3 numbers days from Monday = 0 (``from_crontab`` warns about
    it): ``0 6 * * 1`` would run on Tuesdays. Names avoid any ambiguity.
    Ranges follow cronie: bounds as written (``5-7`` is Friday to Sunday,
    ``7-7`` Sunday), the first not after the last, and ``1/2`` means
    ``1-7/2``.
    """
    days: set[int] = set()
    for part in field.split(","):
        base, _, step_text = part.partition("/")
        step = int(step_text) if step_text.isdigit() and int(step_text) > 0 else 1
        if step_text and step_text != str(step):
            raise ValueError(f"invalid step {step_text!r}")
        if base == "*":
            first, last = 0, 6
        elif "-" in base:
            first_text, last_text = base.split("-", 1)
            first, last = _crontab_day(first_text), _crontab_day(last_text)
            if first > last:
                raise ValueError(f"invalid range {base!r}")
        else:
            first = last = _crontab_day(base)
            if step_text:
                last = 7
        days.update(day % 7 for day in range(first, last + 1, step))
    if len(days) == 7:
        return "*"
    return ",".join(_DAY_NAMES[day] for day in sorted(days))


def cron_trigger(expression: str, timezone: ZoneInfo | str, jitter: int = 0) -> CronTrigger:
    """A trigger with crontab semantics; raises ValueError."""
    fields = expression.split()
    if len(fields) != 5:
        raise ValueError("a cron expression has five fields, for example 0 6 * * 1")
    minute, hour, day, month, day_of_week = fields
    if day != "*" and day_of_week != "*":
        # crontab ORs both fields, APScheduler ANDs them: refuse the ambiguity.
        raise ValueError("restrict the day of the month or the day of the week, not both")
    try:
        return CronTrigger(
            minute=minute,
            hour=hour,
            day=day,
            month=month,
            day_of_week=_days_of_week(day_of_week),
            timezone=timezone,
            jitter=jitter or None,
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(f"invalid cron expression: {exc}") from None


def validate_cron(expression: str) -> str:
    """Five-field cron expression accepted by the scheduler; raises ValueError."""
    expression = " ".join(expression.split())
    if len(expression) > 100:
        raise ValueError("cron expression too long")
    trigger = cron_trigger(expression, "UTC")
    if trigger.get_next_fire_time(None, datetime.now(UTC)) is None:
        raise ValueError("this cron expression never runs")
    return expression
