"""microsoft.detections.action_types: the ActionType values a query compares, checked
against Defender's lists.

Every case in fakes/shared/detection-action-types.json, which LibreDevOpsHelpers'
Test-LdoDetectionRule meets too; and reading the lists from files.
"""

import json

import pytest

from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import action_types

SHARED = json.loads((FOLDER / "detection-action-types.json").read_text("utf-8"))
LISTED = action_types.parse(SHARED["action_types"], "shared")
QUERIES = cases("detection-action-types")


@pytest.mark.parametrize("case", QUERIES, ids=ids(QUERIES))
def test_shared_case(case):
    found = action_types.problems(case["query"], LISTED)
    rows = [[note.line, note.column, note.severity, note.rule, note.message] for note in found]
    assert rows == case["notes"]


def test_the_tables_with_the_column_are_the_shared_files():
    assert sorted(action_types._with_column()) == SHARED["tables_with_action_type"]


def test_files_are_read_together_as_one_list(tmp_path):
    published = tmp_path / "ActionTypeSchema-latest.json"
    published.write_text(
        json.dumps([{"TableName": "DeviceEvents", "ActionTypes": ["AntivirusDetection"]}]),
        encoding="utf-8",
    )
    extra = tmp_path / "more.yaml"
    extra.write_text(
        "- tableName: DeviceEvents\n  actionTypes: [UsbDriveMounted]\n"
        "- TableName: IdentityLogonEvents\n  ActionTypes: [LogonFailed]\n",
        encoding="utf-8",
    )
    assert action_types.read([published, extra]) == {
        "DeviceEvents": frozenset({"AntivirusDetection", "UsbDriveMounted"}),
        "IdentityLogonEvents": frozenset({"LogonFailed"}),
    }


def test_a_list_under_tables_is_read():
    document = {"tables": [{"TableName": "DeviceEvents", "ActionTypes": ["A"]}]}
    assert action_types.parse(document, "x") == {"DeviceEvents": frozenset({"A"})}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"DeviceEvents": ["A"]}, "x is not a list of tables' action types"),
        ([{"TableName": "DeviceEvents"}], "x: each entry needs a TableName and a list"),
        (["DeviceEvents"], "x: each entry needs a TableName and a list"),
        ([{"TableName": "DeviceEvents", "ActionTypes": [1]}], "x: DeviceEvents's ActionTypes"),
    ],
    ids=["not-a-list", "no-action-types", "not-an-entry", "not-text"],
)
def test_a_list_that_is_not_one_is_an_input_error(document, message):
    with pytest.raises(InputError, match=message):
        action_types.parse(document, "x")


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("bad.json", "[", "is not JSON"),
        ("bad.yaml", "a: [", "is not YAML"),
        ("empty.yaml", "", "is not YAML: the input is empty"),
        ("null.yaml", "---\n", "is not a list"),
    ],
    ids=["json", "yaml", "empty", "null"],
)
def test_a_file_that_cannot_be_read_is_an_input_error(tmp_path, name, text, message):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        action_types.read([path])


@pytest.mark.parametrize(
    ("written", "value"),
    [
        ('"a\\"b\\\\c\\n"', 'a"b\\c\n'),
        ("'it\\'s'", "it's"),
        ('@"C:\\x ""q"""', 'C:\\x "q"'),
        ("h@'x''y'", "x'y"),
        ('H"hidden"', "hidden"),
        ("```multi\nline```", "multi\nline"),
        ('"\\q"', "q"),
        ('"\\u00e9\\x41\\a\\0\\u12"', "\u00e9A\a\0u12"),
    ],
    ids=[
        *("escapes", "single", "verbatim", "hidden-verbatim", "hidden", "fenced", "unknown"),
        "by-its-code",
    ],
)
def test_a_string_literal_is_read_as_kusto_reads_it(written, value):
    assert action_types._literal(written) == value


def test_an_action_type_with_nothing_after_it_is_not_a_comparison():
    assert action_types.problems("DeviceNetworkEvents | project ActionType", LISTED) == []
    assert action_types.problems("DeviceNetworkEvents | where ActionType ==", LISTED) == []


def test_the_column_used_otherwise_is_not_a_comparison():
    query = "DeviceNetworkEvents | summarize count() by ActionType, RemoteIP"
    assert action_types.problems(query, LISTED) == []


def test_an_in_list_that_is_not_closed_is_not_read():
    query = 'DeviceNetworkEvents | where ActionType in ("Nope"'
    assert action_types.problems(query, LISTED) == []
