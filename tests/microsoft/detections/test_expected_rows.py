"""A case's output rows: each matched on the columns it gives by a result row of its own, in
any order, its values read as the result's columns' types; and a miss said with the result
rows nearest it."""

from datetime import UTC, datetime, timedelta

import pytest

from libre_devops_helpers.microsoft.detections import expected_rows
from libre_devops_helpers.microsoft.detections.emulator import Result

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
SIX_HOURS_AGO = (NOW - timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
RESULT = Result(
    ["Severity", "Status", "Open", "Oldest"],
    [
        ["High", "New", 2, SIX_HOURS_AGO],
        ["Medium", "Active", 1, "2026-12-20T09:00:00Z"],
    ],
    ["string", "string", "long", "datetime"],
)


def _problems(output, result=RESULT):
    return expected_rows.problems(output, result, now=NOW)


def test_rows_that_match_in_any_order_pass():
    assert (
        _problems([{"Severity": "Medium", "Open": 1}, {"Severity": "High", "Oldest": "-6h"}]) == []
    )
    assert _problems([{"Oldest": "2026-12-20T10:00:00+01:00"}]) == []


def test_a_row_no_result_row_matches_is_said_with_the_nearest():
    assert _problems([{"Severity": "High", "Status": "Active", "Open": 2}]) == [
        "no result row matches output[0] {Severity: High, Status: Active, Open: 2}; nearest: "
        "{Severity: High, Status: New, Open: 2}, {Severity: Medium, Status: Active, Open: 1}"
    ]


def test_equal_expected_rows_need_a_result_row_each():
    twice = [{"Severity": "High"}, {"Severity": "High"}]
    assert _problems(twice) == [
        "no result row matches output[1] {Severity: High}; nearest: {Severity: High}, "
        "{Severity: Medium}"
    ]
    two_highs = Result(["Severity"], [["High"], ["Low"], ["High"]], ["string"])
    assert _problems(twice, two_highs) == []


def test_a_row_takes_another_s_match_when_that_one_can_move():
    # The first expected row fits both result rows and the second only the first: matched
    # in order, the first would take the row the second needs.
    result = Result(["A", "B"], [["x", 1], ["x", 2]], ["string", "long"])
    assert _problems([{"A": "x"}, {"A": "x", "B": 1}], result) == []


def test_a_result_with_no_rows_matches_nothing():
    empty = Result(["Severity"], [], ["string"])
    assert _problems([{"Severity": "High"}], empty) == [
        "no result row matches output[0] {Severity: High}: the result has no rows"
    ]


def test_a_column_the_result_lacks_or_a_value_of_the_wrong_type():
    assert _problems([{"Owner": "ana", "Open": "two"}]) == [
        "the result has no column Owner, which output[0] gives",
        "output[0].Open is a long column: 'two' is not a whole number",
    ]


@pytest.mark.parametrize(
    ("kind", "engine", "written"),
    [
        ("decimal", "2.5", 2.5),
        ("real", 1, 1.0),
        ("int", 3, 3),
        ("guid", "7C1D0A52-0000-0000-0000-000000000001", "7c1d0a52-0000-0000-0000-000000000001"),
        ("timespan", "01:00:00", "1:00:00"),
        ("timespan", "-1.02:00:00", "-1.02:00:00"),
        ("dynamic", {"k": [1]}, {"k": [1]}),
        ("dynamic", '{"k": 1}', {"k": 1}),
        ("dynamic", "text", "text"),
        ("bool", True, True),
        ("string", "", None),
        ("long", None, None),
        ("datetime", "", None),
    ],
)
def test_values_compare_as_their_column_s_type(kind, engine, written):
    result = Result(["Value"], [[engine]], [kind])
    assert _problems([{"Value": written}], result) == []


def test_an_odd_timespan_is_compared_as_written():
    result = Result(["Value"], [["later"]], ["timespan"])
    assert _problems([{"Value": "1:00:00"}], result)


def test_with_no_types_from_the_engine_the_values_say():
    result = Result(
        ["Name", "Count", "When", "Bag", "Flag", "Empty"],
        [["ana", 2, SIX_HOURS_AGO, {"a": 1}, True, None]],
    )
    row = {"Name": "ana", "Count": 2, "When": "-6h", "Bag": {"a": 1}, "Flag": True, "Empty": None}
    assert _problems([row], result) == []
    assert _problems([{"Name": "bob"}], result) != []
