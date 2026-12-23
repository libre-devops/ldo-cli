import json

import pytest

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.detections import tables


def test_the_shipped_tables_are_the_ones_microsofts_reference_lists():
    known = tables.defender_tables()
    assert len(known) == 66
    process = known["DeviceProcessEvents"]
    assert process["Timestamp"] == "datetime"
    assert process["ReportId"] == "long"
    # Defender holds this JSON as text, where a workspace's copy of the table has it parsed.
    assert process["AdditionalFields"] == "string"
    for added in ("TenantId", "TimeGenerated", "Type", "SourceSystem", "MachineGroup"):
        assert added not in process
    assert "AccountUpn" in known["IdentityInfo"]
    assert "AccountUPN" not in known["IdentityInfo"]
    every_type = {kind for columns in known.values() for kind in columns.values()}
    assert every_type <= tables.TYPES


def test_a_column_microsoft_spells_two_ways_is_there_in_both():
    known = tables.defender_tables()
    for table in ("CloudAppEvents", "IdentityLogonEvents"):
        assert known[table]["Isp"] == known[table]["ISP"] == "string"
    # Two columns, not two spellings: the reference gives each its own meaning.
    assert {"LogonId", "LogonID"} <= set(known["DeviceProcessEvents"])


def test_each_call_gives_a_copy_of_its_own():
    first = tables.defender_tables()
    first["DeviceProcessEvents"]["Mine"] = "string"
    del first["EmailEvents"]
    second = tables.defender_tables()
    assert "Mine" not in second["DeviceProcessEvents"]
    assert "EmailEvents" in second


def test_the_sentinel_tables_are_the_workspaces_and_apart_from_defenders():
    known = tables.sentinel_tables()
    for name in (
        "SecurityIncident",
        "SecurityAlert",
        "SigninLogs",
        "AADNonInteractiveUserSignInLogs",
        "AADServicePrincipalSignInLogs",
        "AuditLogs",
        "IdentityInfo",
        "SentinelHealth",
        "Usage",
        "OfficeActivity",
        "AzureActivity",
        "ThreatIntelIndicators",
        "BehaviorAnalytics",
        "Watchlist",
    ):
        assert known[name]["TimeGenerated"] == "datetime", name
        assert known[name]["Type"] == "string", name
    assert known["SecurityIncident"]["IncidentNumber"] == "int"
    # The reference leaves TenantId off a few pages, and nothing here adds a column by hand.
    assert "TenantId" in known["SecurityIncident"]
    assert "TenantId" not in known["SecurityAlert"]
    # The workspace's own IdentityInfo, not Defender's: the two spell a column differently.
    assert "AccountUPN" in known["IdentityInfo"]
    assert "AccountUpn" not in known["IdentityInfo"]
    assert "AccountUpn" in tables.defender_tables()["IdentityInfo"]
    every_type = {kind for columns in known.values() for kind in columns.values()}
    assert every_type <= tables.TYPES


def test_each_call_gives_a_sentinel_copy_of_its_own():
    first = tables.sentinel_tables()
    first["SecurityIncident"]["Mine"] = "string"
    assert "Mine" not in tables.sentinel_tables()["SecurityIncident"]


def test_tables_of_a_repositorys_own_are_read_from_a_file(tmp_path):
    path = tmp_path / "tables.json"
    path.write_text(
        json.dumps({"tables": {"MyTable": {"Timestamp": "datetime", "Detail": "string"}}}),
        encoding="utf-8",
    )
    assert tables.read_tables(path) == {"MyTable": {"Timestamp": "datetime", "Detail": "string"}}


def test_tables_written_as_lists_of_columns_are_read(tmp_path):
    path = tmp_path / "tables.json"
    document = {
        "$comment": "canonical dataset tables",
        "incidents": [
            {"name": "IncidentId", "type": "string"},
            {"name": "CreatedTime", "type": "datetime", "description": "a note is passed over"},
        ],
        "Lookup": [{"name": "Value", "type": "string"}],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    assert tables.read_tables(path) == {
        "incidents": {"IncidentId": "string", "CreatedTime": "datetime"},
        "Lookup": {"Value": "string"},
    }


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({}, "has no tables"),
        ({"$schema": "x"}, "has no tables"),
        ({"T": {"a": "string"}}, "table T is not a list of columns"),
        ({"T": []}, "table T has no columns"),
        ({"T": ["a"]}, "column 1 of table T is not a name and a type"),
        ({"T": [{"name": "a"}]}, "column 1 of table T is not a name and a type"),
        (
            {"T": [{"name": "a", "type": "string"}, {"name": 2, "type": "string"}]},
            "column 2 of table T is not a name and a type",
        ),
        (
            {"T": [{"name": "a", "type": "string"}, {"name": "a", "type": "long"}]},
            "table T lists the column a twice",
        ),
        ({"T": [{"name": "a", "type": "varchar"}]}, "T.a has the type 'varchar'"),
        ({"My Table": [{"name": "a", "type": "string"}]}, "'My Table' is not a table name"),
        ({"T": [{"name": "1a", "type": "string"}]}, "'1a' is not a column name"),
    ],
    ids=[
        "empty",
        "notes-only",
        "map",
        "no-columns",
        "text",
        "no-type",
        "number-name",
        "twice",
        "type",
        "table-name",
        "column-name",
    ],
)
def test_a_listed_tables_file_that_cannot_be_used_says_why(document, message):
    with pytest.raises(InputError) as caught:
        tables.parse_tables(document, "mine.json")
    assert message in str(caught.value)
    assert str(caught.value).startswith("mine.json")


def test_a_file_with_no_tables_is_shown_both_shapes():
    with pytest.raises(InputError) as caught:
        tables.parse_tables([], "mine.json")
    assert '{"tables": {"MyTable"' in (caught.value.hint or "")
    assert '{"MyTable": [{"name": "Timestamp"' in (caught.value.hint or "")


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "has no tables"),
        ({"tables": []}, "has no tables"),
        ({"tables": {"T": {}}}, "table T has no columns"),
        ({"tables": {"T": ["a"]}}, "table T has no columns"),
        ({"tables": {"T": {"a": "varchar"}}}, "T.a has the type 'varchar'"),
        ({"tables": {"My Table": {"a": "string"}}}, "'My Table' is not a table name"),
        ({"tables": {"T": {"1a": "string"}}}, "'1a' is not a column name"),
    ],
    ids=["list", "tables-list", "empty", "columns-list", "type", "table-name", "column-name"],
)
def test_a_tables_file_that_cannot_be_used_says_why(document, message):
    with pytest.raises(InputError) as caught:
        tables.parse_tables(document, "mine.json")
    assert message in str(caught.value)
    assert str(caught.value).startswith("mine.json")


def test_a_tables_file_that_is_not_json_is_refused(tmp_path):
    path = tmp_path / "tables.json"
    path.write_text("{tables", encoding="utf-8")
    with pytest.raises(InputError, match="is not JSON"):
        tables.read_tables(path)


def test_a_wrong_type_is_told_the_types_kusto_has():
    with pytest.raises(InputError) as caught:
        tables.parse_tables({"tables": {"T": {"a": "text"}}}, "mine.json")
    assert caught.value.hint == "use one of " + ", ".join(sorted(tables.TYPES))


@pytest.mark.parametrize("kind", [["string"], {"a": 1}, None, 3])
def test_a_type_that_is_not_text_is_an_error(kind):
    with pytest.raises(InputError, match=r"T\.a has the type"):
        tables.parse_tables({"tables": {"T": {"a": kind}}}, "mine.json")


def test_a_file_nested_too_deep_is_an_error(tmp_path):
    path = tmp_path / "mine.json"
    path.write_text("[" * 200_000 + "]" * 200_000)
    with pytest.raises(InputError, match="nested too deep"):
        tables.read_tables(path)


KNOWN = ["DeviceProcessEvents", "EmailEvents", "AlertInfo", "AlertEvidence"]


def test_the_tables_a_query_names_are_found_in_order():
    query = (
        "let mail = EmailEvents | where Subject has 'DeviceProcessEvents';\n"
        "AlertInfo | join AlertEvidence on AlertId\n"
        "| join (EmailEvents) on NetworkMessageId"
    )
    assert tables.referenced(query, KNOWN) == ["EmailEvents", "AlertInfo", "AlertEvidence"]


@pytest.mark.parametrize(
    "hidden",
    [
        "'DeviceProcessEvents'",
        '"DeviceProcessEvents"',
        '"a \\" DeviceProcessEvents"',
        "@'C:\\DeviceProcessEvents'",
        '@"say ""DeviceProcessEvents"""',
        "```\nDeviceProcessEvents\n```",
        "// DeviceProcessEvents",
    ],
    ids=["single", "double", "escaped", "verbatim", "verbatim-doubled", "multi-line", "comment"],
)
def test_a_tables_name_in_a_string_or_comment_is_not_the_table(hidden):
    assert tables.referenced(f"EmailEvents | where x == {hidden}\n| take 1", KNOWN) == [
        "EmailEvents"
    ]


@pytest.mark.parametrize(
    ("query", "required"),
    [
        ("DeviceProcessEvents | take 1", ["Timestamp", "DeviceId", "ReportId"]),
        ("EmailEvents | join DeviceProcessEvents on x", ["Timestamp", "DeviceId", "ReportId"]),
        ("AlertInfo | join AlertEvidence on AlertId", ["Timestamp"]),
        ("AlertInfo | join EmailEvents on x", ["Timestamp", "ReportId"]),
        ("EmailEvents", ["Timestamp", "ReportId"]),
        ("MyTable | take 1", ["Timestamp", "ReportId"]),
    ],
    ids=["device", "device-joined", "alerts", "alert-and-email", "email", "unknown"],
)
def test_the_columns_defender_needs_follow_the_tables_read(query, required):
    assert tables.required_columns(query, KNOWN) == required
