"""A case's expected result rows (its ``output``): each one must match a row of the query's
result of its own on the columns it gives, in any order. Other columns are not compared.

A value is written as a row's value is (``values.typed``), by the type of the result's
column: a time as ``-6h``, ``now`` or a time with its zone, a number as a number. Two equal
expected rows need two result rows. Each expected row that matches none is said, with the
result rows nearest it.

Public API::

    from libre_devops_helpers.microsoft.detections import expected_rows

    problems = expected_rows.problems(case.output, result, now=run_started)
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

from libre_devops_helpers.core import util
from libre_devops_helpers.microsoft.detections.emulator import Result
from libre_devops_helpers.microsoft.detections.values import When, typed

# How many of the result's rows a miss names, the nearest first.
NEAREST = 2
_SPAN = re.compile(r"(?P<sign>-?)(?:(?P<days>\d+)\.)?(?P<h>\d+):(?P<m>\d+):(?P<s>\d+(?:\.\d+)?)")
_NUMBERS = ("int", "long", "real", "decimal")


# An expected row as read: each column's Kusto type, and its value as it compares.
_Read = dict[str, tuple[str, Any]]


def problems(output: Sequence[dict[str, Any]], result: Result, *, now: datetime) -> list[str]:
    """What is wrong with ``result`` given the rows a case expects in it: a value that
    cannot be read as its column's type, a column the result does not have, and each
    expected row no result row of its own matches."""
    found: list[str] = []
    expected: list[_Read] = []
    for number, row in enumerate(output):
        read, wrong = _read(number, row, result, now)
        found += wrong
        expected.append(read)
    if found:
        return found
    matches = [[_matches(row, actual, result) for actual in result.rows] for row in expected]
    for number in _unmatched(matches):
        found.append(_miss(number, output[number], expected[number], result))
    return found


def _read(
    number: int, row: dict[str, Any], result: Result, now: datetime
) -> tuple[_Read, list[str]]:
    """An expected row's values as its columns' types hold them, and what cannot be read."""
    read: _Read = {}
    wrong: list[str] = []
    for column, value in row.items():
        if column not in result.columns:
            wrong.append(f"the result has no column {column}, which output[{number}] gives")
            continue
        kind = _kind(result, column, value)
        try:
            read[column] = (kind, _comparable(kind, typed(kind, value), now))
        except ValueError as exc:
            wrong.append(f"output[{number}].{column} is a {kind} column: {exc}")
    return read, wrong


def _kind(result: Result, column: str, value: Any) -> str:
    """The Kusto type of ``column``: as the engine gave it, or else as the values say."""
    if result.types:
        return result.types[result.columns.index(column)]
    at = result.columns.index(column)
    sample = next((row[at] for row in result.rows if row[at] not in (None, "")), None)
    if isinstance(sample, bool):
        return "bool"
    if isinstance(sample, int | float):
        return "real"
    if isinstance(sample, dict | list):
        return "dynamic"
    if isinstance(sample, str) and util.parse_datetime(sample) and isinstance(value, str):
        return "datetime"
    return "string"


def _comparable(kind: str, value: Any, now: datetime) -> Any:
    """A value written in a case, as it compares with the engine's."""
    if value is None or value == "":
        return None
    if isinstance(value, When):
        return value.fixed if value.fixed is not None else now - (value.offset or timedelta())
    return _COMPARABLE.get(kind, _same)(value)


def _engine(kind: str, value: Any) -> Any:
    """A value the engine gave, as it compares with one a case writes. Kusto gives an empty
    text for a null string, so empty and null are one."""
    if value is None or value == "":
        return None
    if kind == "datetime":
        return util.parse_datetime(value)
    return _COMPARABLE.get(kind, _same)(value)


def _same(value: Any) -> Any:
    return value


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _guid(value: Any) -> str:
    return str(value).lower()


def _timespan(value: Any) -> timedelta | str:
    match = _SPAN.fullmatch(str(value))
    if match is None:
        return str(value)
    span = timedelta(
        days=int(match.group("days") or 0),
        hours=int(match.group("h")),
        minutes=int(match.group("m")),
        seconds=float(match.group("s")),
    )
    return -span if match.group("sign") else span


def _dynamic(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


_COMPARABLE: dict[str, Callable[[Any], Any]] = {
    **dict.fromkeys(_NUMBERS, _number),
    "guid": _guid,
    "timespan": _timespan,
    "dynamic": _dynamic,
}


def _matches(expected: _Read, actual: list[Any], result: Result) -> bool:
    return all(_equal(column, read, actual, result) for column, read in expected.items())


def _equal(column: str, read: tuple[str, Any], actual: list[Any], result: Result) -> bool:
    kind, value = read
    return bool(_engine(kind, actual[result.columns.index(column)]) == value)


def _unmatched(matches: list[list[bool]]) -> list[int]:
    """The expected rows left without a result row of their own when as many as can be
    are matched, each result row to one expected row at most."""
    owner: dict[int, int] = {}

    def claim(row: int, seen: set[int]) -> bool:
        for candidate, fits in enumerate(matches[row]):
            if not fits or candidate in seen:
                continue
            seen.add(candidate)
            if candidate not in owner or claim(owner[candidate], seen):
                owner[candidate] = row
                return True
        return False

    return [row for row in range(len(matches)) if not claim(row, set())]


def _miss(number: int, written: dict[str, Any], expected: _Read, result: Result) -> str:
    """An expected row no result row matched, with the result rows nearest it."""
    shown = _shown(written)
    if not result.rows:
        return f"no result row matches output[{number}] {shown}: the result has no rows"
    scored = []
    for index, actual in enumerate(result.rows):
        same = sum(_equal(column, read, actual, result) for column, read in expected.items())
        scored.append((-same, index))
    nearest = []
    for _score, index in sorted(scored)[:NEAREST]:
        actual = result.rows[index]
        values = {column: actual[result.columns.index(column)] for column in written}
        nearest.append(_shown(values))
    return f"no result row matches output[{number}] {shown}; nearest: {', '.join(nearest)}"


def _shown(row: dict[str, Any]) -> str:
    return "{" + ", ".join(f"{column}: {_value(value)}" for column, value in row.items()) + "}"


def _value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value)
