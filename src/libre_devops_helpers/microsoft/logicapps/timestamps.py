"""Timestamps as the Workflow Definition Language reads, shifts and writes them.

Expressions pass times around as ISO 8601 text, and ``formatDateTime`` and the other
date functions write them with .NET format strings: custom ones such as
``yyyy-MM-ddTHH:mm:ss``, or the standard ``o`` (round trip, the default), ``s``, ``u``
and ``r``. Everything is UTC, as ``utcNow()`` is. A format this does not model raises
rather than guessing. Errors are ``ValueError``: the evaluator says which function.
"""

from __future__ import annotations

import calendar
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

_STANDARD = {
    "o": "yyyy-MM-ddTHH:mm:ss.fffffffK",
    "s": "yyyy-MM-ddTHH:mm:ss",
    "u": "yyyy-MM-dd HH:mm:ssZ",
    "r": "ddd, dd MMM yyyy HH:mm:ss 'GMT'",
}
# A quoted literal, an escaped character, a run of one format letter, or anything else.
_PART = re.compile(r"'[^']*'|\"[^\"]*\"|\\.|([yMdHhmsfFtzK])\1*|.", re.DOTALL)
_SPANS = {
    "second": timedelta(seconds=1),
    "minute": timedelta(minutes=1),
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
    "week": timedelta(weeks=1),
}


def parse_timestamp(value: Any) -> datetime:
    """``value``, ISO 8601 text, as a UTC time; a time with no offset is taken as UTC."""
    if not isinstance(value, str):
        raise ValueError(f"a timestamp is text, not {value!r}")
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        raise ValueError(f"not an ISO 8601 timestamp: {value!r}") from None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def format_timestamp(moment: datetime, layout: str = "o") -> str:
    """``moment`` written with a .NET format string."""
    if len(layout) == 1:
        if layout.lower() not in _STANDARD:
            raise ValueError(f"date format not modelled: {layout!r}")
        layout = _STANDARD[layout.lower()]
    return "".join(_write(match.group(0), moment) for match in _PART.finditer(layout))


def shift(moment: datetime, amount: Any, unit: str) -> datetime:
    """``moment`` moved by ``amount`` units: Second, Minute, Hour, Day, Week, Month or Year."""
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise ValueError(f"a time interval is a whole number, not {amount!r}")
    name = unit.lower().removesuffix("s")
    if name in _SPANS:
        return moment + amount * _SPANS[name]
    if name not in ("month", "year"):
        raise ValueError(f"a time unit is Second, Minute, Hour, Day, Week, Month or Year: {unit!r}")
    months = moment.month - 1 + amount * (12 if name == "year" else 1)
    year, month = moment.year + months // 12, months % 12 + 1
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


def start_of(moment: datetime, unit: str) -> datetime:
    """The start of ``moment``'s hour, day or month."""
    start = moment.replace(minute=0, second=0, microsecond=0)
    if unit in ("day", "month"):
        start = start.replace(hour=0)
    if unit == "month":
        start = start.replace(day=1)
    return start


def _write(part: str, moment: datetime) -> str:
    if part[:1] in ("'", '"'):
        return part[1:-1]
    if part.startswith("\\"):
        return part[1:]
    writer = _WRITERS.get(part[:1])
    return part if writer is None else writer(part, moment)


def _year(part: str, moment: datetime) -> str:
    return f"{moment.year % 100:02d}" if len(part) == 2 else f"{moment.year:0{len(part)}d}"


def _month(part: str, moment: datetime) -> str:
    if len(part) >= 4:
        return calendar.month_name[moment.month]
    if len(part) == 3:
        return calendar.month_abbr[moment.month]
    return f"{moment.month:0{len(part)}d}"


def _day(part: str, moment: datetime) -> str:
    if len(part) >= 4:
        return calendar.day_name[moment.weekday()]
    if len(part) == 3:
        return calendar.day_abbr[moment.weekday()]
    return f"{moment.day:0{len(part)}d}"


def _two_digits(read: Callable[[datetime], int]) -> Callable[[str, datetime], str]:
    """A writer for H, h, m and s: one letter is unpadded, two pad to two digits."""
    return lambda part, moment: f"{read(moment):0{min(len(part), 2)}d}"


def _fraction(part: str, moment: datetime) -> str:
    digits = f"{moment.microsecond:06d}0"[: len(part)]  # .NET writes up to seven digits
    return digits.rstrip("0") if part.startswith("F") else digits


def _offset(part: str, moment: datetime) -> str:
    if part.startswith("K"):
        return "Z"
    return {1: "+0", 2: "+00"}.get(len(part), "+00:00")


_WRITERS: dict[str, Callable[[str, datetime], str]] = {
    "y": _year,
    "M": _month,
    "d": _day,
    "H": _two_digits(lambda moment: moment.hour),
    "h": _two_digits(lambda moment: (moment.hour % 12) or 12),
    "m": _two_digits(lambda moment: moment.minute),
    "s": _two_digits(lambda moment: moment.second),
    "f": _fraction,
    "F": _fraction,
    "t": lambda part, moment: ("AM" if moment.hour < 12 else "PM")[: len(part)],
    "z": _offset,
    "K": _offset,
}
