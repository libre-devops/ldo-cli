"""scripts/defender_tables.py: the changes made to Microsoft's table schemas, and the check
that the tables shipped are what they make of Microsoft's, in third_party/azure-sentinel."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "defender_tables.py"
spec = importlib.util.spec_from_file_location("defender_tables", SCRIPT)
defender_tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(defender_tables)


def test_log_analytics_columns_go_and_types_are_spelt_as_kusto_spells_them():
    original = {
        "Name": "DeviceThing",
        "Properties": [
            {"Name": "TenantId", "Type": "string"},
            {"Name": "Timestamp", "Type": "DateTime"},
            {"Name": "TimeGenerated", "Type": "datetime"},
            {"name": "Detail", "type": "Object"},
            {"Name": "Flag", "Type": "Boolean"},
            {"Name": "_BilledSize", "Type": "real"},
            {"Name": "Size", "Type": "Long"},
        ],
    }
    assert defender_tables.table(original) == (
        "DeviceThing",
        {"Timestamp": "datetime", "Detail": "dynamic", "Flag": "bool", "Size": "long"},
    )


def test_identity_infos_second_spelling_of_accountupn_goes():
    original = {
        "Name": "IdentityInfo",
        "Properties": [
            {"Name": "AccountUPN", "Type": "string"},
            {"Name": "AccountUpn", "Type": "string"},
        ],
    }
    assert defender_tables.table(original) == ("IdentityInfo", {"AccountUpn": "string"})


@pytest.mark.parametrize(
    ("properties", "message"),
    [
        ([{"Name": "A", "Type": "varchar"}], "the type 'varchar' is not one this knows"),
        ([{"Name": "A", "Type": "string"}, {"Name": "a", "Type": "long"}], "a is given twice"),
    ],
    ids=["type", "twice"],
)
def test_a_schema_this_cannot_settle_stops_the_script(properties, message):
    with pytest.raises(SystemExit, match=message):
        defender_tables.table({"Name": "T", "Properties": properties})


def test_the_notice_and_source_come_first():
    shipped = defender_tables.document(
        [{"Name": "T", "Properties": []}], "    MIT License\n    x\n"
    )
    assert list(shipped) == ["$comment", "source", "tables"]
    assert shipped["$comment"].endswith("Microsoft's notice:\n\nMIT License\nx")
    assert defender_tables.COMMIT in shipped["source"]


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
    assert "41 tables" in capsys.readouterr().out
    assert len(json.loads(stale.read_text(encoding="utf-8"))["tables"]) == 41
