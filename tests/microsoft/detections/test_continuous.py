"""microsoft.detections.continuous: a continuous rule's query against Defender's limits.

Every query case in fakes/shared/detection-continuous.json, which LibreDevOpsHelpers'
Test-LdoDetectionRule meets too, reading the query with Kusto.Language. Its rule cases, which
read a file, are test_checks'.
"""

import json

import pytest

from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.microsoft.detections import continuous

QUERIES = cases("detection-continuous")
RULES = json.loads((FOLDER / "detection-continuous.json").read_text("utf-8"))


def _rows(notes: list[Note]) -> list[list[object]]:
    return [[note.line, note.column, note.severity, note.rule, note.message] for note in notes]


@pytest.mark.parametrize("case", QUERIES, ids=ids(QUERIES))
def test_shared_query_case(case):
    assert _rows(continuous.problems(case["query"])) == case["notes"]


def test_the_lists_are_the_shared_files():
    limits = RULES["limits"]
    assert sorted(continuous.TABLES) == limits["tables"]
    assert list(continuous.OPERATORS) == limits["operators"]
    assert sorted(continuous.FUNCTIONS) == limits["functions"]
    assert limits["instead"] == continuous.INSTEAD
    assert sorted(continuous.EMAIL_COLUMNS) == limits["email_columns"]


@pytest.mark.parametrize(
    ("frequency", "expected"),
    [("PT0S", True), ("pt0s", True), (" PT0S ", True), ("PT1H", False), (0, False), (None, False)],
)
def test_is_continuous(frequency, expected):
    assert continuous.is_continuous(frequency) is expected


def test_a_query_that_is_only_lets_has_no_table_to_check():
    found = continuous.problems("let a = 1;\nlet b = 2;")
    assert [note.rule for note in found] == ["continuous-let", "continuous-let"]


def test_a_dashed_name_is_one_operator_only_when_written_together():
    (note,) = continuous.problems("DeviceEvents | mv-expand A")
    assert note.message.startswith("mv-expand is not")
    assert continuous.problems("DeviceEvents | project A - B") == []


def test_a_pipe_at_the_end_names_no_operator():
    assert continuous.problems("DeviceEvents |") == []


def test_a_token_knows_where_it_ends():
    tokens, comments = continuous.read_tokens('A | where B == "c" // d')
    assert [(token.text, token.end) for token in tokens][-1] == ('"c"', 18)
    assert [comment.text for comment in comments] == ["// d"]
