"""``microsoft.xdr.pivot``, against the cases it shares with LibreDevOpsHelpers.

``tests/fakes/shared/pivot.json`` holds what each case is given and what the package makes of
it, with the tables and the columns each family is looked for in. What a case is given is
written by hand. What is made of it is recorded from the package, and read through before it
is kept:

    LDO_RECORD_PIVOT=1 just test tests/microsoft/xdr/test_pivot.py

Record it again when the tables change (``just defender-tables``). Then copy the file to the
PowerShell module's ``tests/shared``, and its ``tables`` into that module's
``pivot-tables.json``.
"""

import json
import os
import re
from datetime import UTC, datetime
from typing import Any

import pytest

from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.tables import QueryResult
from libre_devops_helpers.core.timewindow import Window
from libre_devops_helpers.microsoft.detections import tables
from libre_devops_helpers.microsoft.xdr import pivot

KNOWN = tables.defender_tables()
WEEK = Window(datetime(2026, 12, 7, tzinfo=UTC), datetime(2026, 12, 15, tzinfo=UTC), "x")
RECORD = FOLDER / "pivot.json"
RECORDING = os.environ.get("LDO_RECORD_PIVOT") == "1"
CASES = cases("pivot")
# What a case is given. The rest of it is what the package makes of that: the indicators
# read, the query written, what a reply was read as, or the error and its hint.
GIVEN = ("name", "kind", "values", "tables", "from", "to", "rows")
COLUMNS = ["Indicator", "Table", "Column", "Events", "FirstSeen", "LastSeen", "Found"]


def moment(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def stamp(value: datetime | None) -> str | None:
    return f"{value:%Y-%m-%dT%H:%M:%SZ}" if value else None


def has(table: str, *columns: str) -> dict:
    """The row a table answers with to say which columns it has."""
    return {"Table": table, "Found": ",".join(columns)}


def seen(indicator: str, table: str, column: str, events: int, first: str, last: str) -> dict:
    """The row a table answers with for an indicator seen in one of its columns."""
    return {
        "Indicator": indicator,
        "Table": table,
        "Column": column,
        "Events": events,
        "FirstSeen": first,
        "LastSeen": last,
        "Found": "",
    }


def reply(*rows: dict) -> QueryResult:
    return QueryResult(tuple(COLUMNS), tuple({**dict.fromkeys(COLUMNS), **row} for row in rows))


def made_of(case: dict[str, Any]) -> dict[str, Any]:
    """What the package makes of what ``case`` is given."""
    window = Window(moment(case.get("from")), moment(case.get("to")), "x")
    try:
        if "tables" not in case:
            read = pivot.read_indicators(case["kind"], case["values"])
            return {
                "indicators": [
                    {"given": i.given, "family": i.family, "searched": list(i.searched)}
                    for i in read
                ]
            }
        planned = pivot.plan(case["kind"], case["values"], KNOWN, window, only=case["tables"])
    except InputError as refused:
        return {"error": str(refused), "hint": refused.hint}
    if "rows" not in case:
        return {"query": planned.query}
    found = pivot.read(planned, QueryResult(tuple(COLUMNS), tuple(case["rows"])))
    return {
        "found": {
            "sightings": [
                {
                    "indicator": sighting.indicator,
                    "kind": sighting.kind,
                    "table": sighting.table,
                    "column": sighting.column,
                    "events": sighting.events,
                    "first_seen": stamp(sighting.first_seen),
                    "last_seen": stamp(sighting.last_seen),
                }
                for sighting in found.sightings
            ],
            "searched": [
                {
                    "table": search.table,
                    "time": search.time,
                    "columns": list(search.columns),
                    "lists": list(search.lists),
                }
                for search in found.searched
            ],
            "missing_tables": list(found.missing_tables),
            "missing_columns": list(found.missing_columns),
            "not_seen": list(found.not_seen),
        }
    }


def listed_tables() -> list[dict[str, Any]]:
    """Every table the package ships, in its order: the column its events are dated by, and
    each column an indicator is looked for in with its family, in the table's order."""
    single: dict[tuple[str, str], str] = {}
    several: dict[tuple[str, str], str] = {}
    for family in pivot.FAMILIES:
        for search in pivot.searches([family], KNOWN):
            single.update({(search.table, column): family for column in search.columns})
            several.update({(search.table, column): family for column in search.lists})
    listed = []
    for table, columns in KNOWN.items():
        listed.append(
            {
                "table": table,
                "time": pivot.time_column(columns),
                "columns": {c: single[table, c] for c in columns if (table, c) in single},
                "lists": {c: several[table, c] for c in columns if (table, c) in several},
            }
        )
    return listed


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_a_case_gives_what_the_shared_cases_say(case):
    if RECORDING:
        return
    assert made_of(case) == {key: value for key, value in case.items() if key not in GIVEN}


def test_the_shared_file_holds_the_tables_the_kinds_and_the_limit_of_the_package():
    # The columns are chosen by name from the schema the package ships, so a change to the
    # schema, or to the names a family goes by, shows here as the columns it adds or drops.
    # The PowerShell module holds this list, and is checked against the same file.
    shared = json.loads(RECORD.read_text("utf-8"))
    document = {
        "about": shared["about"],
        "version": shared["version"],
        "kinds": {kind: list(families) for kind, families in pivot.KINDS.items()},
        "limits": {"indicators": pivot.MAX_INDICATORS},
        "tables": listed_tables(),
        "cases": [
            {**{key: case[key] for key in GIVEN if key in case}, **made_of(case)}
            for case in shared["cases"]
        ],
    }
    if RECORDING:
        RECORD.write_text(json.dumps(document, indent=2, ensure_ascii=True) + "\n", "utf-8")
        return
    assert document == shared
    # Key order is part of it: a table's columns are searched in the table's own order.
    assert [list(table["columns"]) for table in document["tables"]] == [
        list(table["columns"]) for table in shared["tables"]
    ]


def test_each_sort_of_case_is_among_the_shared_cases():
    made = [set(made_of(case)) for case in CASES]
    for sort in ({"indicators"}, {"query"}, {"found"}, {"error", "hint"}):
        assert sort in made


def test_every_kind_is_made_of_families_and_has_a_reader_and_a_name():
    for kind, families in pivot.KINDS.items():
        assert set(families) <= set(pivot.FAMILIES)
        assert kind in pivot._READERS
        assert kind in pivot._CALLED


def test_more_indicators_than_one_query_takes_are_refused():
    addresses = [f"10.0.{number // 256}.{number % 256}" for number in range(1001)]
    with pytest.raises(InputError, match="1,001 indicators is more than one query looks for"):
        pivot.read_indicators("ip", addresses)
    assert len(pivot.read_indicators("ip", addresses[:1000])) == 1000


def test_the_endpoint_api_searches_the_device_tables_and_names_the_rest():
    planned = pivot.plan("ip", ["203.0.113.7"], KNOWN, WEEK, device_tables_only=True)
    assert planned.searches
    assert all(search.table.startswith("Device") for search in planned.searches)
    assert "EmailEvents" in planned.left_out
    assert "EmailEvents" not in planned.query
    with pytest.raises(InputError, match="no table left to search for an IP address") as refused:
        pivot.plan(
            "ip", ["203.0.113.7"], KNOWN, WEEK, only=["EmailEvents"], device_tables_only=True
        )
    assert "leave out --endpoint" in (refused.value.hint or "")


def test_a_table_that_is_nearly_one_is_guessed_at():
    with pytest.raises(InputError) as refused:
        pivot.plan("ip", ["203.0.113.7"], KNOWN, WEEK, only=["DeviceNetworkEvent"])
    assert refused.value.hint == "did you mean DeviceNetworkEvents?"
    with pytest.raises(InputError) as unknown:
        pivot.plan("hash", ["ab" * 32], KNOWN, WEEK, only=["Nothing"])
    assert (unknown.value.hint or "").startswith("use one of AlertEvidence, ")


def test_a_table_with_no_time_is_searched_whole_and_a_window_may_have_no_ends():
    undated = {"Assets": {"Name": "string", "PublicIP": "string"}}
    planned = pivot.plan("ip", ["203.0.113.7"], undated, WEEK)
    assert planned.searches == (pivot.Search("Assets", None, ("PublicIP",)),)
    assert "| extend At = datetime(null)\n" in planned.query
    assert "| where At" not in planned.query
    open_ended = pivot.plan("ip", ["203.0.113.7"], KNOWN, Window(None, None, "ever"))
    assert "| where At" not in open_ended.query


def test_only_text_columns_hold_one_value_and_a_name_that_is_not_one_is_refused():
    odd = {"Events": {"Timestamp": "datetime", "RemoteIP": "long", "LocalIP": "string"}}
    assert pivot.searches(["ip"], odd) == (pivot.Search("Events", "Timestamp", ("LocalIP",)),)
    with pytest.raises(ValueError, match=re.escape("not a table or column name: 'T | take 1'")):
        pivot.searches(["ip"], {"T | take 1": {"RemoteIP": "string"}})


def test_a_column_of_several_values_is_searched_by_the_first_spelling_alone():
    planned = pivot.plan(
        "ip", ["::ffff:10.0.0.5", "2001:db8::1"], KNOWN, WEEK, only=["DeviceNetworkInfo"]
    )
    assert 'let terms = dynamic(["10.0.0.5", "2001:db8::1"]);' in planned.query
    found = pivot.read(
        planned,
        reply(
            has("DeviceNetworkInfo", "Timestamp", "IPAddresses"),
            seen("10.0.0.5", "DeviceNetworkInfo", "IPAddresses", 1, None, None),
        ),
    )
    assert found.searched == (pivot.Search("DeviceNetworkInfo", "Timestamp", (), ("IPAddresses",)),)
    assert [(s.indicator, s.column) for s in found.sightings] == [
        ("::ffff:10.0.0.5", "IPAddresses")
    ]
