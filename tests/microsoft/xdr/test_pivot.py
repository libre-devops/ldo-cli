import json
import re
from datetime import UTC, datetime

import pytest

from fakes.shared_cases import FOLDER, cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.tables import QueryResult
from libre_devops_helpers.core.timewindow import Window
from libre_devops_helpers.microsoft.detections import tables
from libre_devops_helpers.microsoft.xdr import pivot

KNOWN = tables.defender_tables()
WEEK = Window(datetime(2026, 12, 7, tzinfo=UTC), datetime(2026, 12, 15, tzinfo=UTC), "x")
CASES = cases("pivot")
READING = [case for case in CASES if "tables" not in case]
PLANNING = [case for case in CASES if "tables" in case]
COLUMNS = ["Indicator", "Table", "Column", "Events", "FirstSeen", "LastSeen", "Found"]


def moment(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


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


@pytest.mark.parametrize("case", READING, ids=ids(READING))
def test_indicators_are_read_as_the_shared_cases_say(case):
    if "error" in case:
        with pytest.raises(InputError) as refused:
            pivot.read_indicators(case["kind"], case["values"])
        assert str(refused.value) == case["error"]
        return
    found = pivot.read_indicators(case["kind"], case["values"])
    assert [
        {"given": i.given, "family": i.family, "searched": list(i.searched)} for i in found
    ] == case["indicators"]


@pytest.mark.parametrize("case", PLANNING, ids=ids(PLANNING))
def test_the_query_is_written_as_the_shared_cases_say(case):
    window = Window(moment(case.get("from")), moment(case.get("to")), "x")
    if "error" in case:
        with pytest.raises(InputError) as refused:
            pivot.plan(case["kind"], case["values"], KNOWN, window, only=case["tables"])
        assert str(refused.value) == case["error"]
        return
    planned = pivot.plan(case["kind"], case["values"], KNOWN, window, only=case["tables"])
    assert planned.query == case["query"]


@pytest.mark.parametrize("family", list(pivot.FAMILIES))
def test_each_family_is_looked_for_in_the_columns_the_shared_file_lists(family):
    # The columns are chosen by name from the schema the package ships, so a change to the
    # schema, or to the names a family goes by, shows here as the columns it adds or drops.
    listed = json.loads((FOLDER / "pivot.json").read_text("utf-8"))["columns"][family]
    found = {
        search.table: {
            "time": search.time,
            "columns": list(search.columns),
            "lists": list(search.lists),
        }
        for search in pivot.searches([family], KNOWN)
    }
    assert found == listed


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


def test_sightings_come_in_the_order_asked_newest_first_with_spellings_added_together():
    planned = pivot.plan(
        "ip", ["10.0.0.5", "203.0.113.7", "192.0.2.9"], KNOWN, WEEK, only=["DeviceNetworkEvents"]
    )
    events = "DeviceNetworkEvents"
    found = pivot.read(
        planned,
        reply(
            has(events, "Timestamp", "RemoteIP", "LocalIP", "InitiatingProcessRemoteSessionIP"),
            seen("203.0.113.7", events, "RemoteIP", 2, "2026-12-10T09:00:00Z", "2026-12-12T09:00Z"),
            seen(
                "::FFFF:203.0.113.7",
                events,
                "RemoteIP",
                3,
                "2026-12-08T09:00Z",
                "2026-12-11T09:00Z",
            ),
            seen("203.0.113.7", events, "LocalIP", 1, "2026-12-14T09:00Z", "2026-12-14T09:00Z"),
            seen("10.0.0.5", events, "LocalIP", 4, "2026-12-09T09:00Z", "2026-12-09T10:00Z"),
            seen("198.51.100.1", events, "LocalIP", 9, "2026-12-09T09:00Z", "2026-12-09T10:00Z"),
        ),
    )
    assert [(s.indicator, s.column, s.events) for s in found.sightings] == [
        ("10.0.0.5", "LocalIP", 4),
        ("203.0.113.7", "LocalIP", 1),
        ("203.0.113.7", "RemoteIP", 5),
    ]
    together = found.sightings[2]
    assert together.kind == "ip"
    assert together.first_seen == datetime(2026, 12, 8, 9, tzinfo=UTC)
    assert together.last_seen == datetime(2026, 12, 12, 9, tzinfo=UTC)
    assert found.not_seen == ("192.0.2.9",)
    assert found.missing_tables == found.missing_columns == ()


def test_a_sighting_with_no_times_keeps_none_and_sorts_last():
    planned = pivot.plan("user", ["alice@contoso.example"], KNOWN, WEEK, only=["AlertEvidence"])
    found = pivot.read(
        planned,
        reply(
            has("AlertEvidence", "Timestamp", "AccountUpn"),
            seen("alice@contoso.example", "AlertEvidence", "AccountUpn", 1, None, None),
            seen("ALICE@contoso.example", "AlertEvidence", "AccountUpn", 1, None, None),
        ),
    )
    (sighting,) = found.sightings
    assert (sighting.events, sighting.first_seen, sighting.last_seen) == (2, None, None)


def test_what_the_tenant_lacks_is_told_apart_from_what_was_searched():
    only = ["EmailEvents", "DeviceNetworkEvents", "CloudStorageAggregatedEvents", "UrlClickEvents"]
    planned = pivot.plan("ip", ["203.0.113.7"], KNOWN, WEEK, only=only)
    found = pivot.read(
        planned,
        reply(
            # No answer for EmailEvents: the tenant has no such table.
            has("DeviceNetworkEvents", "Timestamp", "RemoteIP", "LocalIP"),
            # Defender spells this column IpAddress, a workspace IPAddress: one is enough.
            has("CloudStorageAggregatedEvents", "Timestamp", "IpAddress"),
            # Without its time no row is in the window, so nothing here was searched.
            has("UrlClickEvents", "TimeGenerated", "IPAddress"),
        ),
    )
    assert found.missing_tables == ("EmailEvents",)
    assert found.missing_columns == (
        "DeviceNetworkEvents.InitiatingProcessRemoteSessionIP",
        "UrlClickEvents.Timestamp",
    )
    assert found.searched == (
        pivot.Search("DeviceNetworkEvents", "Timestamp", ("RemoteIP", "LocalIP")),
        pivot.Search("CloudStorageAggregatedEvents", "Timestamp", ("IpAddress",)),
    )
    assert found.sightings == ()
    assert found.not_seen == ("203.0.113.7",)


def test_a_table_with_none_of_its_columns_was_not_searched():
    planned = pivot.plan("hash", ["ab" * 32], KNOWN, WEEK, only=["EmailAttachmentInfo"])
    found = pivot.read(planned, reply(has("EmailAttachmentInfo", "Timestamp", "FileName")))
    assert found.searched == ()
    assert found.missing_columns == ("EmailAttachmentInfo.SHA256",)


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
