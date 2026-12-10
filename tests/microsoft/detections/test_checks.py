"""microsoft.detections.checks: a rule or hunt file checked, each problem placed in it.

The rule cases in fakes/shared/detection-continuous.json, which LibreDevOpsHelpers'
Test-LdoDetectionRule meets too, and the action types a file's query compares.
"""

import json

import pytest

from fakes.shared_cases import FOLDER, ids
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.microsoft.detections import action_types, checks

RULES = json.loads((FOLDER / "detection-continuous.json").read_text("utf-8"))
LISTED = action_types.parse(
    json.loads((FOLDER / "detection-action-types.json").read_text("utf-8"))["action_types"],
    "shared",
)


def _rows(notes: list[Note]) -> list[list[object]]:
    return [[note.line, note.column, note.severity, note.rule, note.message] for note in notes]


@pytest.mark.parametrize("case", RULES["rules"], ids=ids(RULES["rules"]))
def test_shared_rule_case(case, tmp_path):
    path = tmp_path / "rule.yaml"
    path.write_text(case["rule"], encoding="utf-8")
    found = checks.check_file(path)
    assert found.continuous is case["continuous"]
    assert _rows(found.notes) == case["notes"]


def test_a_file_that_cannot_be_read_is_one_problem(tmp_path):
    path = tmp_path / "binary.yaml"
    path.write_bytes(b"\xff\xfe\x00bad")
    (note,) = checks.check_file(path).notes
    assert (note.line, note.column, note.rule) == (1, 1, "rule-file")


def test_a_yaml_error_without_a_place_is_placed_at_the_start():
    note = checks.yaml_note(None)
    assert (note.line, note.column, note.rule) == (1, 1, "rule-file")
    assert note.message == "the input is empty"


def _write(tmp_path, text):
    path = tmp_path / "rule.yaml"
    path.write_text(text, encoding="utf-8")
    return path


SCHEDULED = """\
display_name: A
frequency: PT1H
query: |
  IdentityDirectoryEvents
  | where ActionType == "SID History changed"
"""


def test_a_scheduled_rule_is_checked_for_action_types_when_lists_are_given(tmp_path):
    path = _write(tmp_path, SCHEDULED)
    assert checks.check_file(path).notes == []
    found = checks.check_file(path, listed=LISTED)
    assert found.continuous is False
    assert _rows(found.notes) == [
        [
            5,
            25,
            "error",
            "action-type",
            '"SID History changed" is not an action type of IdentityDirectoryEvents, as '
            'Defender\'s schema lists them: did you mean "SID-History changed"?',
        ]
    ]


def test_a_continuous_rule_has_both_checks_in_the_order_they_are_written(tmp_path):
    text = SCHEDULED.replace("PT1H", "PT0S") + "  | summarize count() by AccountName\n"
    found = checks.check_file(_write(tmp_path, text), listed=LISTED)
    assert [(note.line, note.rule) for note in found.notes] == [
        (5, "action-type"),
        (6, "continuous-operator"),
        (6, "continuous-function"),
    ]


def test_a_hunt_with_no_frequency_is_checked_for_action_types(tmp_path):
    text = "name: A\nquery: 'DeviceNetworkEvents | where ActionType == \"Nope\"'\n"
    (note,) = checks.check_file(_write(tmp_path, text), listed=LISTED).notes
    assert (note.line, note.column, note.rule) == (2, 8, "action-type")
    assert note.message.endswith("(line 1, position 43 of the query)")


def test_a_file_with_no_query_has_nothing_to_check_unless_it_runs_continuously(tmp_path):
    path = _write(tmp_path, "display_name: A\nfrequency: PT1H\n")
    assert checks.check_file(path, listed=LISTED).notes == []
    path = _write(tmp_path, "display_name: A\nfrequency: PT0S\n")
    (note,) = checks.check_file(path, listed=LISTED).notes
    assert note.rule == "rule-query"
