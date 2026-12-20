"""scripts/sentinel_tables.py: reading Microsoft's Azure Monitor Logs reference, and the check
that the tables shipped are what the script makes of the columns listed in
third_party/microsoft-learn."""

import importlib.util
import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest

from fakes.http import Text, fake_session, routes
from libre_devops_helpers.core.http import ApiClient

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "sentinel_tables.py"
spec = importlib.util.spec_from_file_location("sentinel_tables", SCRIPT)
sentinel_tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sentinel_tables)

FOLDER = "/en-us/azure/azure-monitor/reference/tables/"
# A page as the reference writes one: front matter, a table of the table's attributes that is
# not its columns, and the columns, with each underscore escaped for markdown, one in
# backticks and one in bold.
THING_LOGS = (
    "---\n"
    "title: Azure Monitor Logs reference - ThingLogs - Azure Monitor | Microsoft Learn\n"
    "updated_at: 2026-08-28T22:09:00.0000000Z\n"
    "---\n\n"
    "# Azure Monitor Logs reference - ThingLogs - Azure Monitor\n\n"
    "## Table attributes\n\n"
    "| Attribute | Value |\n"
    "| --- | --- |\n"
    "| **Basic** table support | No |\n\n"
    "## Columns\n\n"
    "| Column | Type | Description |\n"
    "| --- | --- | --- |\n"
    "| \\_BilledSize | real | The record size in bytes |\n"
    "| Client\\_IPAddress | string | Where from |\n"
    "| `Quoted` | `dynamic` | In backticks |\n"
    "| **Bold** | Bool | In bold, its type in capitals |\n"
    "| TimeGenerated | datetime | When |\n"
)
OTHER_THING = (
    "# Azure Monitor Logs reference - OtherThing\n\n"
    "| Column | Type | Description |\n"
    "|:---|:---|:---|\n"
    "| TimeGenerated | datetime | When |\n"
    "| Count | long | How many |\n"
)


def page(name: str, *rows: str) -> str:
    """A table's page with the rows given."""
    head = (
        f"# Azure Monitor Logs reference - {name} - Azure Monitor\n\n"
        "| Column | Type | Description |\n| --- | --- | --- |\n"
    )
    return head + "".join(row + "\n" for row in rows)


def listing(**tables: dict[str, str]) -> dict:
    """What --read writes, for tables of the columns given."""
    found = {
        name: {"page": name.lower(), "updated": "2026-08-28", "columns": columns}
        for name, columns in tables.items()
    }
    return {
        "source": "https://example.test/index",
        "read": "2026-12-20",
        "licence": "names and types only",
        "tables": found,
    }


def test_a_pages_columns_are_read_however_it_writes_them():
    assert sentinel_tables.columns("ThingLogs", THING_LOGS) == {
        "_BilledSize": "real",
        "Client_IPAddress": "string",
        "Quoted": "dynamic",
        "Bold": "bool",
        "TimeGenerated": "datetime",
    }


def test_a_column_listed_twice_alike_is_one_column():
    text = page("T", "| A | string | once |", "| A | string | again |")
    assert sentinel_tables.columns("T", text) == {"A": "string"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (page("Other", "| A | string | a |"), "T: its page is not headed with its name"),
        ("No heading\n", "T: its page is not headed with its name"),
        (page("T"), "T: its page lists no columns"),
        (page("T", "| A B | string | a space |"), "T: cannot read the row 'A B | string'"),
        (page("T", "| A | big int | two words |"), "T: cannot read the row 'A | big int'"),
        (page("T", "| A |"), "T: cannot read the row 'A'"),
        (
            page("T", "| A | string | once |", "| A | long | again |"),
            "T: A is listed as string and as long",
        ),
    ],
    ids=["heading", "no-heading", "empty", "name", "type", "short", "twice"],
)
def test_a_page_that_cannot_be_read_stops_the_script(text, message):
    with pytest.raises(SystemExit, match=re.escape(message)):
        sentinel_tables.columns("T", text)


def test_the_day_a_page_last_changed_is_its_front_matters():
    assert sentinel_tables.updated(THING_LOGS) == "2026-08-28"
    assert sentinel_tables.updated(OTHER_THING) == ""


def test_a_type_kusto_does_not_have_stops_the_script():
    with pytest.raises(SystemExit, match=re.escape("T.A: the type 'varchar' is not one Kusto")):
        sentinel_tables.table("T", {"A": "varchar"})


def test_two_columns_that_differ_only_in_capitals_are_a_slip_unless_said(monkeypatch):
    listed = {"LogonId": "long", "LogonID": "long"}
    with pytest.raises(SystemExit, match="T: LogonId and LogonID are both listed"):
        sentinel_tables.table("T", listed)
    monkeypatch.setattr(sentinel_tables, "TWO_COLUMNS", {"T": frozenset(listed)})
    assert sentinel_tables.table("T", listed) == listed


def test_what_it_is_and_where_from_come_first(monkeypatch):
    monkeypatch.setattr(sentinel_tables, "TWO_COLUMNS", {})
    shipped = sentinel_tables.document(listing(B={"X": "bool"}, A={"Y": "string"}))
    assert list(shipped) == ["$comment", "source", "tables"]
    assert "https://example.test/index" in shipped["$comment"]
    assert "as read on 2026-12-20" in shipped["$comment"]
    assert shipped["source"] == "https://example.test/index"
    assert list(shipped["tables"]) == ["A", "B"]
    assert shipped["tables"]["B"] == {"X": "bool"}


def test_a_table_the_script_names_and_the_reference_does_not_stops_it(monkeypatch):
    monkeypatch.setattr(sentinel_tables, "TWO_COLUMNS", {"Gone": frozenset({"a", "A"})})
    with pytest.raises(SystemExit, match="Gone: named in this script, and not a table listed"):
        sentinel_tables.document(listing(T={"A": "string"}))


def learn(pages: dict[str, str]):
    """A client for a Microsoft Learn that serves ``pages``, and the adapter recording it."""
    table = {FOLDER + name: (200, Text(text, "text/markdown")) for name, text in pages.items()}
    session, adapter = fake_session(routes(table))
    return ApiClient("https://learn.microsoft.com", None, session=session), adapter


PAGES = {"thinglogs": THING_LOGS, "otherthing": OTHER_THING}


def test_reading_takes_every_table_the_script_names(monkeypatch):
    monkeypatch.setattr(sentinel_tables, "TABLES", ("ThingLogs", "OtherThing"))
    api, adapter = learn(PAGES)
    pauses: list[float] = []
    read = sentinel_tables.read(api, date(2026, 12, 20), pauses.append)
    assert read["source"] == sentinel_tables.SOURCE
    assert read["read"] == "2026-12-20"
    assert read["licence"] == sentinel_tables.LICENCE
    assert list(read["tables"]) == ["ThingLogs", "OtherThing"]
    assert read["tables"]["OtherThing"] == {
        "page": "otherthing",
        "updated": "",
        "columns": {"TimeGenerated": "datetime", "Count": "long"},
    }
    assert read["tables"]["ThingLogs"]["updated"] == "2026-08-28"
    assert pauses == [sentinel_tables.PAUSE]
    # Each page is asked for as markdown, and nothing is sent that says who is asking.
    assert [request.headers["Accept"] for request in adapter.requests] == ["text/markdown"] * 2
    assert all("Authorization" not in request.headers for request in adapter.requests)


def test_a_web_page_in_place_of_markdown_stops_the_script(monkeypatch):
    monkeypatch.setattr(sentinel_tables, "TABLES", ("ThingLogs",))
    api, _ = learn({"thinglogs": "<!DOCTYPE html><html></html>"})
    with pytest.raises(SystemExit, match="sent a web page, not the page's markdown"):
        sentinel_tables.read(api, date(2026, 12, 20), lambda _: None)


def test_the_tables_shipped_are_what_the_script_makes_of_microsofts(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sentinel_tables.py", "--check"])
    assert sentinel_tables.main() == 0


def test_the_script_reads_every_table_the_package_ships():
    listed = json.loads(sentinel_tables.LISTED.read_text(encoding="utf-8"))
    assert list(listed["tables"]) == list(sentinel_tables.TABLES)
    assert listed["licence"] == sentinel_tables.LICENCE


def test_a_check_against_changed_tables_fails(monkeypatch, tmp_path, capsys):
    stale = tmp_path / "sentinel-tables.json"
    stale.write_text(json.dumps({"tables": {}}), encoding="utf-8")
    monkeypatch.setattr(sentinel_tables, "SHIPPED", stale)
    monkeypatch.setattr(sys, "argv", ["sentinel_tables.py", "--check"])
    assert sentinel_tables.main() == 1
    assert "is not current: run just sentinel-tables" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["sentinel_tables.py"])
    assert sentinel_tables.main() == 0
    count = len(sentinel_tables.TABLES)
    assert f"{count} tables" in capsys.readouterr().out
    assert len(json.loads(stale.read_text(encoding="utf-8"))["tables"]) == count


def test_read_writes_what_it_read_then_the_tables(monkeypatch, tmp_path, capsys):
    api, _ = learn(PAGES)
    listed, shipped = tmp_path / "listed.json", tmp_path / "sentinel-tables.json"
    monkeypatch.setattr(sentinel_tables, "ApiClient", lambda *args, **kwargs: api)
    monkeypatch.setattr(sentinel_tables, "LISTED", listed)
    monkeypatch.setattr(sentinel_tables, "SHIPPED", shipped)
    monkeypatch.setattr(sentinel_tables, "PAUSE", 0)
    monkeypatch.setattr(sentinel_tables, "TABLES", ("ThingLogs", "OtherThing"))
    monkeypatch.setattr(sys, "argv", ["sentinel_tables.py", "--read"])
    assert sentinel_tables.main() == 0
    assert "read 2 tables into listed.json" in capsys.readouterr().out
    assert set(json.loads(listed.read_text(encoding="utf-8"))["tables"]) == {
        "ThingLogs",
        "OtherThing",
    }
    made = json.loads(shipped.read_text(encoding="utf-8"))["tables"]
    assert made["OtherThing"] == {"TimeGenerated": "datetime", "Count": "long"}
    assert list(made) == ["OtherThing", "ThingLogs"]
