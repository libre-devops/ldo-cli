from pathlib import Path

import pytest

from libre_devops_helpers.core.errors import ApiError
from libre_devops_helpers.core.yaml_reader import scan
from libre_devops_helpers.microsoft.detections import tables
from libre_devops_helpers.microsoft.detections.query_errors import (
    QuerySource,
    explain,
    reason,
    source_of,
)

KNOWN = tables.defender_tables()
RULE = Path("rules", "endpoint", "office.yaml")
LITERAL = """\
display_name: Office spawns PowerShell
query: |
  DeviceProcessEvents
  | wher FileName == "powershell.exe"
  | project Timestamp, ReportId, DeviceId
alert:
  severity: high
"""


def source(text: str) -> tuple[QuerySource, str]:
    """Where the query is in ``text``, as the test run finds it, and the query."""
    scanned = scan(text)
    query = scanned.documents[0]["query"]
    return source_of(RULE, text, *scanned.places.at(0, ["query"]), query), query


def engine(message: str) -> ApiError:
    """The error the emulator client raises, as core/http.py writes it."""
    return ApiError(f"kusto: POST /v1/rest/query HTTP 400 {message}", status=400)


# Where the query is ---------------------------------------------------------------------------


def test_a_literal_block_is_placed_with_its_header_line_and_indent():
    assert source(LITERAL)[0] == QuerySource(RULE, 2, 8, (2, 2))


@pytest.mark.parametrize(
    "text",
    [
        "query: |2\n\n    DeviceEvents\n  | take 1\n",
        "query: |-\n\n  DeviceEvents\n  | take 1\n",
    ],
    ids=["indicator", "leading-blank"],
)
def test_a_block_indented_more_or_with_a_blank_first_line_still_maps(text):
    found, query = source(text)
    assert found.block is not None
    header, indent = found.block
    lines = text.split("\n")
    assert lines[header + 2 - 1][indent:] == query.split("\n")[1]


@pytest.mark.parametrize(
    "text",
    [
        "query: >\n  DeviceEvents\n  | take 1\n",
        'query: "DeviceEvents | take 1"\n',
        "query: DeviceEvents | take 1\n",
    ],
    ids=["folded", "quoted", "plain"],
)
def test_a_query_that_is_not_a_literal_block_has_no_block(text):
    assert source(text)[0].block is None


@pytest.mark.parametrize(
    ("text", "query"),
    [
        ("query: |\n", "\n"),
        ("query: |", "DeviceEvents\n"),
        ("query: |\n  DeviceFileEvents\n", "DeviceEvents\n"),
    ],
    ids=["no-text", "file-ends", "file-differs"],
)
def test_a_block_the_file_does_not_hold_as_read_has_no_block(text, query):
    # As for a query reached through an alias, whose place is another node's.
    assert source_of(RULE, text, 1, 8, query) == QuerySource(RULE, 1, 8)


def test_a_place_maps_into_the_file_only_for_a_line_the_query_has():
    found, query = source(LITERAL)
    assert found.place(query, 2, 3) == (4, 5)
    assert found.place(query, 99, 1) is None
    assert QuerySource(RULE, 1, 8).place(query, 2, 3) is None


# What is said -------------------------------------------------------------------------------


def test_a_syntax_error_is_said_at_its_line_and_column_in_the_file():
    found, query = source(LITERAL)
    said = explain(
        found, query, engine("SYN0002: Query operator expected. (line 2, position 3)"), KNOWN
    )
    assert said == f"{RULE}:4:5: the query failed: SYN0002: Query operator expected."


def test_a_syntax_error_in_a_folded_query_is_at_its_start_with_the_place_in_the_query():
    found, query = source("display_name: x\nquery: >\n  DeviceEvents\n  | wher x\n")
    said = explain(
        found, query, engine("SYN0002: Query operator expected. (line 1, position 16)"), KNOWN
    )
    assert said == (
        f"{RULE}:2:8: the query failed: SYN0002: Query operator expected. "
        "(line 1, position 16 of the query)"
    )


def test_a_name_that_cannot_be_resolved_is_placed_where_first_written_with_the_name_meant():
    text = LITERAL.replace("| wher FileName", "| where FileNme")
    found, query = source(text)
    message = "SEM0100: 'where' operator: Failed to resolve scalar expression named 'FileNme'"
    said = explain(found, query, engine(message), KNOWN)
    assert said == f"{RULE}:4:11: the query failed: {message}; did you mean FileName?"


def test_a_misspelt_table_is_offered_the_table_meant():
    text = LITERAL.replace("  DeviceProcessEvents\n", "  DeviceProcesEvents\n").replace(
        "wher ", "where "
    )
    found, query = source(text)
    message = "SEM0100: Failed to resolve table or column expression named 'DeviceProcesEvents'"
    said = explain(found, query, engine(message), KNOWN)
    assert said.startswith(f"{RULE}:3:3: ")
    assert said.endswith("; did you mean DeviceProcessEvents?")


def test_a_name_not_in_the_query_and_like_nothing_known_is_said_at_the_query():
    found, query = source(LITERAL.replace("wher ", "where "))
    message = "SEM0100: Failed to resolve scalar expression named 'Zebra'"
    said = explain(found, query, engine(message), KNOWN)
    assert said == f"{RULE}:2:8: the query failed: {message}"


def test_a_name_known_but_not_here_is_placed_with_no_other_offered():
    # FileName is a DeviceProcessEvents column: the engine would refuse it only from
    # another table, so offering FileName back would not help.
    found, query = source(LITERAL.replace("wher ", "where "))
    message = "SEM0100: Failed to resolve scalar expression named 'FileName'"
    said = explain(found, query, engine(message), KNOWN)
    assert said == f"{RULE}:4:11: the query failed: {message}"


def test_a_name_is_found_as_a_whole_word_not_inside_another():
    text = LITERAL.replace("| wher FileName", "| where FolderPathName == FolderPath")
    found, query = source(text)
    said = explain(
        found,
        query,
        engine("SEM0100: Failed to resolve scalar expression named 'FolderPath'"),
        KNOWN,
    )
    assert said.startswith(f"{RULE}:4:29: ")


def test_the_reason_is_what_the_engine_said_after_the_status():
    assert reason(engine("SYN0002: bad")) == "SYN0002: bad"
    assert reason(ApiError("the emulator is not answering")) == "the emulator is not answering"
