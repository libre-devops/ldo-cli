"""Values a test gives for a column, as its Kusto type holds them."""

from datetime import UTC, datetime, timedelta

import pytest

from libre_devops_helpers.microsoft.detections.values import When, typed

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("kind", "value", "found"),
    [
        ("string", "x", "x"),
        ("long", 3, 3),
        ("datetime", "-6h", When(offset=timedelta(hours=6))),
        ("datetime", "now", When(offset=timedelta())),
        ("dynamic", {"a": 1}, {"a": 1}),
        ("anything", 1, 1),
        ("string", None, None),
    ],
)
def test_a_value_is_held_as_its_column_s_type(kind, value, found):
    assert typed(kind, value) == found


def test_a_time_is_set_when_the_run_starts():
    assert When(offset=timedelta(hours=6)).at(NOW) == "2026-12-20T06:00:00.000000Z"
    fixed = When(fixed=datetime(2026, 12, 1, 10, 0, tzinfo=UTC))
    assert fixed.at(NOW) == "2026-12-01T10:00:00.000000Z"


def test_a_value_that_does_not_fit_says_how_to_write_it():
    with pytest.raises(ValueError, match="put the value in quotes"):
        typed("string", 1)
