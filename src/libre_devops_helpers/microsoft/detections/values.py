"""The values a test gives for a column, as the Kusto type of the column holds them: each
checked first, since the engine would quietly store a value of the wrong type as empty, and
a time given as an offset back from the run's start (``-10m``) set when the run starts.

Public API::

    from libre_devops_helpers.microsoft.detections.values import When, typed

    typed("long", 3)           # 3
    typed("datetime", "-10m")  # When(offset=timedelta(minutes=10))
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from libre_devops_helpers.core import util
from libre_devops_helpers.core.errors import InputError

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TIMESPAN = re.compile(r"-?(?:\d+\.)?\d{1,2}:\d{2}:\d{2}(?:\.\d{1,7})?")
_TIME_HINT = (
    "write now, an offset back from now such as -10m, -2h or -1h30m, or a time with its "
    "zone such as 2026-12-01T10:00:00Z"
)


@dataclass(frozen=True)
class When:
    """A time a test gives: ``offset`` back from the run's start, or ``fixed``."""

    offset: timedelta | None = None
    fixed: datetime | None = None

    def at(self, now: datetime) -> str:
        """This time, in a run that starts at ``now``, as Kusto reads one."""
        moment = self.fixed if self.fixed is not None else now - (self.offset or timedelta())
        return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def typed(kind: str, value: Any) -> Any:
    """``value`` from a test, as a column of the Kusto type ``kind`` holds it: a ValueError
    saying how to write it when it does not fit. A time is a ``When``, set when the run
    starts, and null is null in any column."""
    if value is None:
        return None
    return _TYPED.get(kind, _anything)(value)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict | list):
        # Defender holds some JSON in a text column (a Device table's AdditionalFields), which
        # a rule reads with parse_json: the test gives what the column holds.
        raise ValueError('write the JSON as text, in quotes: \'{"Key": "value"}\'')
    raise ValueError("put the value in quotes")


def _whole(bits: int) -> Callable[[Any], int]:
    def whole(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{value!r} is not a whole number")
        if not -(2 ** (bits - 1)) <= value < 2 ** (bits - 1):
            raise ValueError(f"{value} does not fit in {bits} bits")
        return value

    return whole


def _real(value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{value!r} is not a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Kusto takes no infinity or nan from JSON: leave the value out")
    return value


def _boolean(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{value!r} is not true or false")
    return value


def _time(value: Any) -> When:
    text = value.strip() if isinstance(value, str) else ""
    if text == "now":
        return When(offset=timedelta())
    if text.startswith("-"):
        try:
            return When(offset=util.parse_duration(text[1:]))
        except InputError:
            raise ValueError(f"{value!r} is not a time: {_TIME_HINT}") from None
    parsed = util.parse_datetime(text) if re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", text) else None
    if parsed is None:
        raise ValueError(f"{value!r} is not a time: {_TIME_HINT}")
    return When(fixed=parsed)


def _guid(value: Any) -> str:
    if isinstance(value, str) and _GUID.fullmatch(value):
        return value
    raise ValueError(f"{value!r} is not a GUID")


def _timespan(value: Any) -> str:
    if isinstance(value, str) and _TIMESPAN.fullmatch(value):
        return value
    raise ValueError(f"{value!r} is not a timespan: write hh:mm:ss or d.hh:mm:ss")


def _anything(value: Any) -> Any:
    return value


_TYPED: dict[str, Callable[[Any], Any]] = {
    "string": _text,
    "int": _whole(32),
    "long": _whole(64),
    "real": _real,
    "decimal": _real,
    "bool": _boolean,
    "datetime": _time,
    "guid": _guid,
    "timespan": _timespan,
    "dynamic": _anything,
}
