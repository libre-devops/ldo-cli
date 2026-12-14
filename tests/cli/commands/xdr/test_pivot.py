import json

from fakes.http import json_body, routes
from fakes.tenant import run, usage_error
from libre_devops_helpers.cli.commands.xdr.pivot import Kind
from libre_devops_helpers.microsoft.xdr import pivot

COLUMNS = ["Indicator", "Table", "Column", "Events", "FirstSeen", "LastSeen", "Found"]
GRAPH = "/v1.0/security/runHuntingQuery"
ENDPOINT = "/api/advancedqueries/run"


def has(table: str, *columns: str) -> dict:
    return {"Table": table, "Found": ",".join(columns)}


def seen(indicator: str, table: str, column: str, events: int, first: str, last: str) -> dict:
    return {
        "Indicator": indicator,
        "Table": table,
        "Column": column,
        "Events": events,
        "FirstSeen": first,
        "LastSeen": last,
    }


def answer(*rows: dict) -> dict:
    """runHuntingQuery's reply for the pivot query: its columns, and the rows given."""
    results = [{**dict.fromkeys(COLUMNS, None), "Found": "", **row} for row in rows]
    return {"schema": [{"name": column} for column in COLUMNS], "results": results}


NETWORK = has("DeviceNetworkEvents", "Timestamp", "RemoteIP", "LocalIP")
HIT = seen(
    "203.0.113.7",
    "DeviceNetworkEvents",
    "RemoteIP",
    3,
    "2026-12-08T09:00:00Z",
    "2026-12-12T10:30:00Z",
)


def test_the_kinds_the_command_takes_are_the_ones_the_library_reads():
    assert [kind.value for kind in Kind] == list(pivot.KINDS)


def test_a_pivot_goes_through_graph_and_says_what_it_searched(config_file):
    asked = []

    def hunting(request):
        asked.append(json_body(request))
        return (200, answer(NETWORK, HIT))

    args = ["xdr", "pivot", "ip", "203.0.113.7,192.0.2.9", "--table", "DeviceNetworkEvents"]
    result = run(config_file, routes({GRAPH: hunting}), [*args, "-o", "json"])
    assert result.exit_code == 0, result.output
    (body,) = asked
    assert list(body) == ["Query"]
    assert (
        'dynamic(["203.0.113.7", "::ffff:203.0.113.7", "192.0.2.9", "::ffff:192.0.2.9"])'
        in (body["Query"])
    )
    assert json.loads(result.stdout) == [
        {
            "indicator": "203.0.113.7",
            "kind": "ip",
            "table": "DeviceNetworkEvents",
            "column": "RemoteIP",
            "events": 3,
            "first_seen": "2026-12-08T09:00:00+00:00",
            "last_seen": "2026-12-12T10:30:00+00:00",
        }
    ]
    notes = result.stderr.replace("\n", " ")
    assert "1 of 2 indicator(s) seen, the last 7d: searched 2 column(s) in 1 table(s)" in notes
    assert "not seen: 192.0.2.9" in notes
    assert "DeviceNetworkEvents.InitiatingProcessRemoteSessionIP" in notes


def test_a_pivot_is_a_table_of_sightings_by_default(config_file):
    handler = routes({GRAPH: (200, answer(NETWORK, HIT))})
    args = ["xdr", "pivot", "ip", "203.0.113.7", "--table", "DeviceNetworkEvents", "-o", "csv"]
    result = run(config_file, handler, args)
    assert result.exit_code == 0, result.output
    header, line = result.stdout.splitlines()
    assert header == "INDICATOR,TABLE,COLUMN,EVENTS,FIRST SEEN,LAST SEEN"
    assert line.startswith("203.0.113.7,DeviceNetworkEvents,RemoteIP,3,2026-12-08 ")


def test_indicators_come_from_stdin_or_a_file_as_names_do(config_file, tmp_path):
    asked = []

    def hunting(request):
        asked.append(json_body(request)["Query"])
        return (200, answer(has("DeviceFileEvents", "Timestamp", "SHA256", "SHA1", "MD5")))

    listed = tmp_path / "iocs.csv"
    listed.write_text(f"hash,source\n{'AB' * 32},feed\n{'cd' * 16},feed\n", encoding="utf-8")
    handler = routes({GRAPH: hunting})
    args = ["xdr", "pivot", "hash", "--table", "DeviceFileEvents"]
    from_file = run(config_file, handler, [*args, "-f", str(listed), "--column", "hash"])
    assert from_file.exit_code == 0, from_file.output
    assert f'dynamic(["{"ab" * 32}", "{"cd" * 16}"])' in asked[0]
    # Only the families given are searched: no SHA-1 was.
    assert '"SHA256"' in asked[0]
    assert '"MD5"' in asked[0]
    assert '"SHA1"' not in asked[0]
    assert "0 of 2 indicator(s) seen" in from_file.stderr
    from_stdin = run(config_file, handler, [*args, "-"], stdin="ef" * 20 + "\n")
    assert from_stdin.exit_code == 0, from_stdin.output
    assert '"SHA1"' in asked[1]


def test_a_pivot_through_the_endpoint_searches_the_device_tables_and_says_so(config_file):
    asked = []

    def hunting(request):
        asked.append(json_body(request)["Query"])
        reply = answer(NETWORK, HIT)
        # The endpoint API's own casing: Schema and Name, Results.
        schema = [{"Name": column["name"]} for column in reply["schema"]]
        return (200, {"Schema": schema, "Results": reply["results"]})

    handler = routes({ENDPOINT: hunting})
    result = run(config_file, handler, ["xdr", "pivot", "ip", "203.0.113.7", "--endpoint"])
    assert result.exit_code == 0, result.output
    assert "DeviceNetworkEvents" in asked[0]
    assert "EmailEvents" not in asked[0]
    notes = result.stderr.replace("\n", " ")
    assert "left out, since the Defender for Endpoint API has the device tables only" in notes
    assert "EmailEvents" in notes
    # The device tables this reply said nothing of are not in the tenant.
    assert "not in this tenant, so not searched: DeviceEvents" in notes


def test_a_pivot_that_could_search_nothing_fails_and_never_says_not_seen(config_file):
    handler = routes({GRAPH: (200, answer())})
    args = ["xdr", "pivot", "user", "alice@contoso.example", "--table", "IdentityLogonEvents"]
    result = run(config_file, handler, args)
    assert result.exit_code == 1
    assert result.stdout == ""
    problem = str(result.exception)
    assert problem == "none of the tables to search are in this tenant: IdentityLogonEvents"
    assert "not seen" not in result.stderr


def test_a_pivot_past_thirty_days_says_advanced_hunting_keeps_no_more(config_file):
    handler = routes({GRAPH: (200, answer(NETWORK))})
    args = ["xdr", "pivot", "ip", "203.0.113.7", "--table", "DeviceNetworkEvents"]
    late = run(config_file, handler, [*args, "--since", "45d"])
    assert late.exit_code == 0, late.output
    assert "Advanced Hunting keeps 30 days of events" in late.stderr
    recent = run(config_file, handler, [*args, "--since", "30d"])
    assert "Advanced Hunting keeps" not in recent.stderr


def test_a_long_list_of_indicators_not_seen_is_cut_short(config_file):
    handler = routes({GRAPH: (200, answer(NETWORK))})
    addresses = ",".join(f"192.0.2.{number}" for number in range(1, 14))
    args = ["xdr", "pivot", "ip", addresses, "--table", "DeviceNetworkEvents"]
    result = run(config_file, handler, args)
    assert result.exit_code == 0, result.output
    notes = result.stderr.replace("\n", " ")
    assert "192.0.2.10 and 3 more" in notes
    assert "192.0.2.11" not in notes


def test_the_query_can_be_shown_without_running_it(config_file):
    args = ["xdr", "pivot", "user", "Alice@Contoso.Example", "--since", "30d", "--show-query"]
    result = run(config_file, routes({}), args)  # any request would fail the test
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith('let indicators = dynamic(["alice@contoso.example"]);')
    assert "union isfuzzy=true" in result.stdout
    assert "IdentityLogonEvents" in result.stdout


def test_what_is_not_an_indicator_is_refused_before_anything_runs(config_file):
    refused = run(config_file, routes({}), ["xdr", "pivot", "ip", "10.0.0.0/8"])
    assert refused.exit_code == 1
    assert str(refused.exception) == "not an IP address: 10.0.0.0/8"
    injected = run(
        config_file, routes({}), ["xdr", "pivot", "user", 'a@b.example"]); DeviceInfo //']
    )
    assert injected.exit_code == 1
    assert str(injected.exception).startswith("not a user principal name: ")
    unknown = run(config_file, routes({}), ["xdr", "pivot", "url", "https://contoso.example"])
    assert unknown.exit_code == 2
    assert "'url' is not one of 'ip', 'hash', 'user'" in usage_error(unknown)
    nothing = run(config_file, routes({}), ["xdr", "pivot", "ip"])
    assert str(nothing.exception) == "no indicators given"
