"""microsoft.detections.continuous: a continuous rule's query against Defender's limits.

Every case in fakes/shared/detection-continuous.json, which LibreDevOpsHelpers'
Test-LdoDetectionRule meets too, reading the query with Kusto.Language; and what only a file
on disk can show.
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


@pytest.mark.parametrize("case", RULES["rules"], ids=ids(RULES["rules"]))
def test_shared_rule_case(case, tmp_path):
    path = tmp_path / "rule.yaml"
    path.write_text(case["rule"], encoding="utf-8")
    found = continuous.check_rule(path)
    assert found.continuous is case["continuous"]
    assert _rows(found.notes) == case["notes"]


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


def test_a_file_that_cannot_be_read_is_one_problem(tmp_path):
    path = tmp_path / "binary.yaml"
    path.write_bytes(b"\xff\xfe\x00bad")
    (note,) = continuous.check_rule(path).notes
    assert (note.line, note.column, note.rule) == (1, 1, "rule-file")


def test_a_yaml_error_without_a_place_is_placed_at_the_start():
    note = continuous._yaml_note(None)
    assert (note.line, note.column, note.rule) == (1, 1, "rule-file")
    assert note.message == "the input is empty"


def test_a_query_that_is_only_lets_has_no_table_to_check():
    found = continuous.problems("let a = 1;\nlet b = 2;")
    assert [note.rule for note in found] == ["continuous-let", "continuous-let"]


def test_a_dashed_name_is_one_operator_only_when_written_together():
    (note,) = continuous.problems("DeviceEvents | mv-expand A")
    assert note.message.startswith("mv-expand is not")
    assert continuous.problems("DeviceEvents | project A - B") == []


def test_a_pipe_at_the_end_names_no_operator():
    assert continuous.problems("DeviceEvents |") == []
