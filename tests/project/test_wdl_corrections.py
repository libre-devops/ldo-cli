"""scripts/wdl_corrections.py: the rules that correct Logic Apps' schema, and the check
that the schema shipped is what they make of Microsoft's, in third_party/logic-apps."""

import importlib.util
import json
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "wdl_corrections.py"
spec = importlib.util.spec_from_file_location("wdl_corrections", SCRIPT)
wdl_corrections = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wdl_corrections)


def test_each_listed_value_is_taken_in_lower_case_too():
    schema = {
        "properties": {
            "retry": {"enum": ["None", "Fixed", "none"]},
            "lower": {"enum": ["a", "b"]},
            "numbers": {"enum": [1, 2]},
            "enum": {"type": "object", "properties": {"m/n": {"enum": ["X", "X"]}}},
        },
        "anyOf": [{"enum": ["Http"]}],
    }
    assert list(wdl_corrections._lower_case(schema, "")) == [
        {
            "op": "replace",
            "path": "/properties/retry/enum",
            "value": ["None", "Fixed", "none", "fixed"],
        },
        {
            "op": "replace",
            "path": "/properties/enum/properties/m~1n/enum",
            "value": ["X", "X", "x"],
        },
        {"op": "replace", "path": "/anyOf/0/enum", "value": ["Http", "http"]},
    ]


def test_a_number_or_true_or_false_may_be_an_expression_unless_it_is_a_choice():
    schema = {
        "properties": {
            "count": {"type": "integer"},
            "ratio": {"type": "number"},
            "flag": {"type": "boolean"},
            "both": {"type": ["integer", "string"]},
            "name": {"type": "string"},
            "value": {"anyOf": [{"type": "integer"}, {"type": "string"}]},
        },
        "items": [{"type": "boolean"}],
    }
    assert list(wdl_corrections._expressions(schema, "", None)) == [
        {"op": "replace", "path": "/properties/count/type", "value": ["integer", "string"]},
        {"op": "replace", "path": "/properties/ratio/type", "value": ["number", "string"]},
        {"op": "replace", "path": "/properties/flag/type", "value": ["boolean", "string"]},
        {"op": "replace", "path": "/items/0/type", "value": ["boolean", "string"]},
    ]


def test_the_schema_shipped_is_what_the_corrections_make_of_microsoft_s(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["wdl_corrections.py", "--check"])
    assert wdl_corrections.main() == 0


def test_check_says_when_the_schema_shipped_is_not_current(monkeypatch, tmp_path, capsys):
    shipped = tmp_path / "workflow-definition.schema.json"
    monkeypatch.setattr(wdl_corrections, "SHIPPED", shipped)
    monkeypatch.setattr(sys, "argv", ["wdl_corrections.py", "--check"])
    assert wdl_corrections.main() == 1
    assert "is not current: run just wdl" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["wdl_corrections.py"])
    assert wdl_corrections.main() == 0
    assert "corrections" in capsys.readouterr().out
    assert json.loads(shipped.read_text("utf-8"))["$comment"].endswith("SOFTWARE.")
    monkeypatch.setattr(sys, "argv", ["wdl_corrections.py", "--check"])
    assert wdl_corrections.main() == 0
