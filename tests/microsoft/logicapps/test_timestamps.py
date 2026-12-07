from datetime import UTC, datetime

import pytest

from libre_devops_helpers.microsoft.logicapps.timestamps import (
    format_timestamp,
    parse_timestamp,
    shift,
    start_of,
)

MOMENT = datetime(2026, 1, 31, 9, 5, 7, 123456, tzinfo=UTC)


def test_timestamps_are_read_as_utc_whatever_they_say():
    assert parse_timestamp("2026-01-31T09:05:07.1234567Z") == MOMENT.replace(microsecond=123456)
    assert parse_timestamp("2026-01-31T10:05:07+01:00") == MOMENT.replace(microsecond=0)
    assert parse_timestamp("2026-01-31T09:05:07") == MOMENT.replace(microsecond=0)


@pytest.mark.parametrize("value", ["yesterday", 20260131, None], ids=["text", "number", "null"])
def test_what_is_not_a_timestamp_is_refused(value):
    with pytest.raises(ValueError, match="timestamp"):
        parse_timestamp(value)


@pytest.mark.parametrize(
    ("layout", "expected"),
    [
        ("o", "2026-01-31T09:05:07.1234560Z"),
        ("s", "2026-01-31T09:05:07"),
        ("u", "2026-01-31 09:05:07Z"),
        ("R", "Sat, 31 Jan 2026 09:05:07 GMT"),
        ("yyyy-MM-dd", "2026-01-31"),
        ("dd/MM/yy HH:mm", "31/01/26 09:05"),
        ("d MMMM yyyy, dddd", "31 January 2026, Saturday"),
        ("h:mm tt", "9:05 AM"),
        ("H:m:s.fff", "9:5:7.123"),
        ("ss.FFFFFFF", "07.123456"),
        ("'at' HH\\h zzz K", "at 09h +00:00 Z"),
        ('"day" d', "day 31"),
    ],
)
def test_dotnet_formats_are_written_as_dotnet_writes_them(layout, expected):
    assert format_timestamp(MOMENT, layout) == expected


def test_a_standard_format_not_modelled_is_refused():
    with pytest.raises(ValueError, match="date format not modelled: 'D'"):
        format_timestamp(MOMENT, "D")


@pytest.mark.parametrize(
    ("amount", "unit", "expected"),
    [
        (90, "Second", "2026-01-31T09:06:37"),
        (-5, "Minutes", "2026-01-31T09:00:07"),
        (2, "Hour", "2026-01-31T11:05:07"),
        (1, "Day", "2026-02-01T09:05:07"),
        (1, "Week", "2026-02-07T09:05:07"),
        (1, "Month", "2026-02-28T09:05:07"),  # the 31st has no February: its last day
        (-13, "Month", "2024-12-31T09:05:07"),
        (2, "year", "2028-01-31T09:05:07"),
    ],
)
def test_times_shift_by_any_unit_the_engine_has(amount, unit, expected):
    assert format_timestamp(shift(MOMENT, amount, unit), "s") == expected


@pytest.mark.parametrize(
    ("amount", "unit", "message"),
    [(1.5, "Day", "whole number"), (True, "Day", "whole number"), (1, "Fortnight", "time unit")],
    ids=["fraction", "boolean", "unit"],
)
def test_a_shift_the_engine_refuses_is_refused(amount, unit, message):
    with pytest.raises(ValueError, match=message):
        shift(MOMENT, amount, unit)


def test_the_start_of_an_hour_day_and_month():
    assert [format_timestamp(start_of(MOMENT, unit), "s") for unit in ("hour", "day", "month")] == [
        "2026-01-31T09:00:00",
        "2026-01-31T00:00:00",
        "2026-01-01T00:00:00",
    ]
