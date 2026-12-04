"""The shared cases (tests/fakes/shared) for reading JSON, paths and writing YAML, met by the
library.

merge.json is run by test_json_merge, and yaml-read.json by test_yaml_reader.
LibreDevOpsHelpers runs the same files with Pester.
"""

import json
import re

import pytest

from fakes.shared_cases import cases, ids, shape
from libre_devops_helpers.core import field_paths, json_text, yaml_text
from libre_devops_helpers.core.errors import InputError, NotFoundError

READ = [case for case in cases("json") if case["kind"] == "read"]
EXPAND = [case for case in cases("json") if case["kind"] == "expand"]
PATHS = cases("paths")
YAML = cases("yaml-write")


def _notes(notes):
    """Notes as the cases compare them: not-json ones by line alone, the rest in order."""
    found = [[note.line, note.column, note.severity, note.rule] for note in notes]
    return _split(found)


def _split(notes):
    lines = sorted(note[0] for note in notes if note[3] == "not-json")
    return lines, [note for note in notes if note[3] != "not-json"]


def _outcome(text, repair):
    try:
        parsed = json_text.parse(text, repair=repair)
    except json_text.NotJsonError as exc:
        return {"error": {"repairable": list(exc.repairable), "complete": exc.complete}}
    except InputError:
        return {"error": {"empty": True}}
    return {"documents": shape(parsed.documents), "notes": _notes(parsed.notes)}


def _expected(outcome):
    if "error" in outcome:
        return outcome
    return {"documents": shape(outcome["documents"]), "notes": _split(outcome["notes"])}


@pytest.mark.parametrize("case", READ, ids=ids(READ))
def test_reading(case):
    assert _outcome(case["text"], False) == _expected(case["strict"])
    assert _outcome(case["text"], True) == _expected(case["repaired"])
    assert _notes(json_text.check(case["text"])) == _split(case["check"])


@pytest.mark.parametrize("case", EXPAND, ids=ids(EXPAND))
def test_expanding(case):
    expanded, count = json_text.expand(case["value"])
    assert shape(expanded) == shape(case["expanded"])
    assert count == case["count"]


@pytest.mark.parametrize("case", PATHS, ids=ids(PATHS))
def test_paths(case):
    error = case.get("error")
    if error is None:
        steps = field_paths.parse(case["path"])
        found = [
            {"path": m.path, "value": m.value} for m in field_paths.resolve(case["document"], steps)
        ]
        assert shape(found) == shape(case["matches"])
        assert field_paths.display(steps) == case["display"]
    elif error["kind"] == "syntax":
        with pytest.raises(InputError) as raised:
            field_paths.parse(case["path"])
        at = re.search(r"at character (\d+)", str(raised.value))
        assert (int(at.group(1)) if at else None) == error["character"]
    else:
        with pytest.raises(NotFoundError) as raised:
            field_paths.resolve(case["document"], field_paths.parse(case["path"]))
        assert (str(raised.value), raised.value.hint) == (error["message"], error["hint"])


@pytest.mark.parametrize("case", YAML, ids=ids(YAML))
def test_writing_yaml(case):
    assert yaml_text.dumps(json.loads(case["json"])) == case["yaml"]


def test_every_shared_file_says_what_it_holds_and_has_cases():
    for name in ("json", "paths", "yaml-write", "yaml-read", "merge"):
        assert cases(name), name
