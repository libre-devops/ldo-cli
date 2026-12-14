"""scripts/defender_tables.py: reading Microsoft's advanced hunting reference, the changes
made to what it says, and the check that the tables shipped are what the script makes of the
columns listed in third_party/microsoft-learn."""

import importlib.util
import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest

from fakes.http import Text, fake_session, routes
from libre_devops_helpers.core.http import ApiClient

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "defender_tables.py"
spec = importlib.util.spec_from_file_location("defender_tables", SCRIPT)
defender_tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(defender_tables)

FOLDER = "/en-us/defender-xdr/"
INDEX = """\
# The tables

| Table name | Description |
| --- | --- |
| **[DeviceThing](advanced-hunting-devicething-table)** | Things on devices |
| **[CloudThing](advanced-hunting-cloudthing-table)** (Preview) | Things in the cloud |

See also [the overview](advanced-hunting-overview).
"""
# Rows as the pages really write them: a space, a tab or a non-breaking space inside the
# backticks, bold, a footnote's star written three ways, and Preview.
DEVICE_THING = (
    "# DeviceThing table in the advanced hunting schema\n\n"
    "| Column name | Data type | Description |\n"
    "| --- | --- | --- |\n"
    "| `Timestamp` | `datetime` | When it happened |\n"
    "| ` Padded` | `string` | A space first |\n"
    "| `Tabbed\t` | `long` | A tab last |\n"
    "| `Spaced\xa0` | `boolean` | A non-breaking space last |\n"
    "| **`Bold`** | `Integer` | In bold, its type in capitals |\n"
    "| `Starred`* | `object` | One star |\n"
    "| `Escaped`\\* | `enum` | An escaped star |\n"
    "| `Early` (Preview) *** | `nullable bool` | In preview |\n\n"
    "\\* Only with a licence.\n\n"
    "| Logon type | Description |\n"
    "| --- | --- |\n"
    "| `Interactive` | `string` | Not a column |\n"
)
CLOUD_THING = (
    "# CloudThing table in the advanced hunting schema\n\n"
    "| Column name | Data type | Description |\n"
    "|:---|:---|:---|\n"
    "| `Timestamp` | `datetime` | When it happened |\n"
    "| `Isp` | `string` | Who carried it |\n"
)


def page(name: str, *rows: str) -> str:
    """A table's page with the rows given."""
    head = f"# {name} table\n\n| Column name | Data type | Description |\n| --- | --- | --- |\n"
    return head + "".join(row + "\n" for row in rows)


def listing(**tables: dict[str, str]) -> dict:
    """What --read writes, for tables of the columns given."""
    found = {name: {"page": "p", "columns": columns} for name, columns in tables.items()}
    return {"source": "https://example.test/index", "read": "2026-12-14", "tables": found}


def test_the_index_gives_each_table_its_page():
    assert defender_tables.indexed(INDEX) == {
        "DeviceThing": "advanced-hunting-devicething-table",
        "CloudThing": "advanced-hunting-cloudthing-table",
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("# The tables\n\nNothing here.\n", "the index names no tables"),
        (
            "| [T](advanced-hunting-one-table) | a |\n| [T](advanced-hunting-two-table) | b |\n",
            "T: the index names two pages",
        ),
    ],
    ids=["none", "two"],
)
def test_an_index_that_cannot_be_trusted_stops_the_script(text, message):
    with pytest.raises(SystemExit, match=re.escape(message)):
        defender_tables.indexed(text)


def test_a_pages_columns_are_read_however_it_writes_them():
    assert defender_tables.columns("DeviceThing", DEVICE_THING) == {
        "Timestamp": "datetime",
        "Padded": "string",
        "Tabbed": "long",
        "Spaced": "boolean",
        "Bold": "integer",
        "Starred": "object",
        "Escaped": "enum",
        "Early": "nullable bool",
    }


def test_a_column_listed_twice_alike_is_one_column():
    text = page("T", "| `A` | `string` | once |", "| `A` | `string` | again |")
    assert defender_tables.columns("T", text) == {"A": "string"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (page("Other", "| `A` | `string` | a |"), "T: its page is not headed with its name"),
        ("No heading\n", "T: its page is not headed with its name"),
        (page("T"), "T: its page lists no columns"),
        (page("T", "| A | `string` | no backticks |"), "T: cannot read the row 'A | `string`'"),
        (page("T", "| `A` | text | no backticks |"), "T: cannot read the row '`A` | text'"),
        (page("T", "| `A` (New) | `string` | a mark |"), "T: cannot read the row"),
        (page("T", "| `A` |"), "T: cannot read the row '`A`'"),
        (
            page("T", "| `A` | `string` | once |", "| `A` | `long` | again |"),
            "T: A is listed as string and as long",
        ),
    ],
    ids=["heading", "no-heading", "empty", "name", "type", "mark", "short", "twice"],
)
def test_a_page_that_cannot_be_read_stops_the_script(text, message):
    with pytest.raises(SystemExit, match=re.escape(message)):
        defender_tables.columns("T", text)


def test_types_are_spelt_as_kusto_spells_them():
    listed = defender_tables.columns("DeviceThing", DEVICE_THING)
    assert defender_tables.table("DeviceThing", listed) == {
        "Timestamp": "datetime",
        "Padded": "string",
        "Tabbed": "long",
        "Spaced": "bool",
        "Bold": "int",
        "Starred": "dynamic",
        "Escaped": "string",
        "Early": "bool",
    }


def test_a_type_this_does_not_know_stops_the_script():
    with pytest.raises(
        SystemExit, match=re.escape("T.A: the type 'varchar' is not one this knows")
    ):
        defender_tables.table("T", {"A": "varchar"})


def test_a_second_spelling_goes_beside_the_first(monkeypatch):
    monkeypatch.setattr(defender_tables, "ALSO_SPELT", {"T": {"Isp": "ISP"}})
    shipped = defender_tables.table("T", {"Timestamp": "datetime", "Isp": "string", "Z": "long"})
    assert list(shipped.items()) == [
        ("Timestamp", "datetime"),
        ("Isp", "string"),
        ("ISP", "string"),
        ("Z", "long"),
    ]


@pytest.mark.parametrize(
    ("listed", "message"),
    [
        ({"Other": "string"}, "T: Isp is in ALSO_SPELT, and its page does not list it"),
        ({"Isp": "string", "ISP": "string"}, "T: ISP is in ALSO_SPELT, and its page lists it"),
    ],
    ids=["gone", "settled"],
)
def test_a_second_spelling_the_page_has_overtaken_stops_the_script(monkeypatch, listed, message):
    monkeypatch.setattr(defender_tables, "ALSO_SPELT", {"T": {"Isp": "ISP"}})
    monkeypatch.setattr(defender_tables, "TWO_COLUMNS", {"T": frozenset({"Isp", "ISP"})})
    with pytest.raises(SystemExit, match=re.escape(message)):
        defender_tables.table("T", listed)


def test_two_columns_that_differ_only_in_capitals_are_a_slip_unless_said(monkeypatch):
    listed = {"LogonId": "long", "LogonID": "long"}
    with pytest.raises(SystemExit, match="T: LogonId and LogonID are both listed"):
        defender_tables.table("T", listed)
    monkeypatch.setattr(defender_tables, "TWO_COLUMNS", {"T": frozenset(listed)})
    assert defender_tables.table("T", listed) == listed


def test_what_it_is_and_where_from_come_first(monkeypatch):
    monkeypatch.setattr(defender_tables, "ALSO_SPELT", {})
    monkeypatch.setattr(defender_tables, "TWO_COLUMNS", {})
    shipped = defender_tables.document(listing(B={"X": "boolean"}, A={"Y": "string"}))
    assert list(shipped) == ["$comment", "source", "tables"]
    assert "https://example.test/index" in shipped["$comment"]
    assert "as read on 2026-12-14" in shipped["$comment"]
    assert shipped["source"] == "https://example.test/index"
    assert list(shipped["tables"]) == ["A", "B"]
    assert shipped["tables"]["B"] == {"X": "bool"}


def test_a_table_the_script_names_and_the_reference_does_not_stops_it(monkeypatch):
    monkeypatch.setattr(defender_tables, "ALSO_SPELT", {"Gone": {"A": "a"}})
    monkeypatch.setattr(defender_tables, "TWO_COLUMNS", {})
    with pytest.raises(SystemExit, match="Gone: named in this script, and not a table listed"):
        defender_tables.document(listing(T={"A": "string"}))


def learn(pages: dict[str, str]):
    """A client for a Microsoft Learn that serves ``pages``, and the adapter recording it."""
    table = {FOLDER + name: (200, Text(text, "text/markdown")) for name, text in pages.items()}
    session, adapter = fake_session(routes(table))
    return ApiClient("https://learn.microsoft.com", None, session=session), adapter


PAGES = {
    "advanced-hunting-schema-tables": INDEX,
    "advanced-hunting-devicething-table": DEVICE_THING,
    "advanced-hunting-cloudthing-table": CLOUD_THING,
}


def test_reading_takes_every_table_the_index_names():
    api, adapter = learn(PAGES)
    pauses: list[float] = []
    read = defender_tables.read(api, date(2026, 12, 14), pauses.append)
    assert read["source"] == defender_tables.SOURCE
    assert read["read"] == "2026-12-14"
    assert list(read["tables"]) == ["CloudThing", "DeviceThing"]
    assert read["tables"]["CloudThing"] == {
        "page": "advanced-hunting-cloudthing-table",
        "columns": {"Timestamp": "datetime", "Isp": "string"},
    }
    assert len(read["tables"]["DeviceThing"]["columns"]) == 8
    assert pauses == [defender_tables.PAUSE, defender_tables.PAUSE]
    # Each page is asked for as markdown, and nothing is sent that says who is asking.
    assert [request.headers["Accept"] for request in adapter.requests] == ["text/markdown"] * 3
    assert all("Authorization" not in request.headers for request in adapter.requests)


def test_a_web_page_in_place_of_markdown_stops_the_script():
    api, _ = learn({"advanced-hunting-schema-tables": "<!DOCTYPE html><html></html>"})
    with pytest.raises(SystemExit, match="sent a web page, not the page's markdown"):
        defender_tables.read(api, date(2026, 12, 14), lambda _: None)


def test_the_tables_shipped_are_what_the_script_makes_of_microsofts(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["defender_tables.py", "--check"])
    assert defender_tables.main() == 0


def test_a_check_against_changed_tables_fails(monkeypatch, tmp_path, capsys):
    stale = tmp_path / "defender-tables.json"
    stale.write_text(json.dumps({"tables": {}}), encoding="utf-8")
    monkeypatch.setattr(defender_tables, "SHIPPED", stale)
    monkeypatch.setattr(sys, "argv", ["defender_tables.py", "--check"])
    assert defender_tables.main() == 1
    assert "is not current: run just defender-tables" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["defender_tables.py"])
    assert defender_tables.main() == 0
    assert "66 tables" in capsys.readouterr().out
    assert len(json.loads(stale.read_text(encoding="utf-8"))["tables"]) == 66


def test_read_writes_what_it_read_then_the_tables(monkeypatch, tmp_path, capsys):
    api, _ = learn(PAGES)
    listed, shipped = tmp_path / "listed.json", tmp_path / "defender-tables.json"
    monkeypatch.setattr(defender_tables, "ApiClient", lambda *args, **kwargs: api)
    monkeypatch.setattr(defender_tables, "LISTED", listed)
    monkeypatch.setattr(defender_tables, "SHIPPED", shipped)
    monkeypatch.setattr(defender_tables, "PAUSE", 0)
    monkeypatch.setattr(defender_tables, "ALSO_SPELT", {"CloudThing": {"Isp": "ISP"}})
    monkeypatch.setattr(defender_tables, "TWO_COLUMNS", {})
    monkeypatch.setattr(sys, "argv", ["defender_tables.py", "--read"])
    assert defender_tables.main() == 0
    assert "read 2 tables into listed.json" in capsys.readouterr().out
    assert set(json.loads(listed.read_text(encoding="utf-8"))["tables"]) == {
        "CloudThing",
        "DeviceThing",
    }
    made = json.loads(shipped.read_text(encoding="utf-8"))["tables"]
    assert made["CloudThing"] == {"Timestamp": "datetime", "Isp": "string", "ISP": "string"}
