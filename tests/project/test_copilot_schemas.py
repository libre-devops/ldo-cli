"""scripts/copilot_schemas.py: the schemas shipped are the files Microsoft published, as the
index records them, and reading them again writes the files and the index."""

import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest

from fakes.http import Text, fake_session, routes
from libre_devops_helpers.core.http import ApiClient
from libre_devops_helpers.microsoft.copilot import schemas

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "copilot_schemas.py"
spec = importlib.util.spec_from_file_location("copilot_schemas", SCRIPT)
copilot_schemas = importlib.util.module_from_spec(spec)
spec.loader.exec_module(copilot_schemas)


def _index():
    return json.loads((schemas.FOLDER / schemas.INDEX).read_text("utf-8"))


def test_the_schemas_shipped_are_those_downloaded():
    assert copilot_schemas.problems(_index()) == []


def test_a_changed_missing_or_unknown_file_is_a_problem(tmp_path, monkeypatch):
    index = _index()
    for entry in index["schemas"]:
        (tmp_path / entry["file"]).write_bytes((schemas.FOLDER / entry["file"]).read_bytes())
    first, second = index["schemas"][0], index["schemas"][1]
    (tmp_path / first["file"]).write_text("{}")
    (tmp_path / second["file"]).unlink()
    (tmp_path / "extra.json").write_text("{}")
    index["schemas"] = index["schemas"][:-1]
    monkeypatch.setattr(schemas, "FOLDER", tmp_path)
    found = copilot_schemas.problems(index)
    assert f"{first['file']} is not what was downloaded on {first['read']}" in found
    assert f"{second['file']} is missing" in found
    assert "extra.json is not indexed" in found
    assert any("is not indexed from https://" in problem for problem in found)


def test_reading_writes_each_schema_and_records_it(tmp_path, monkeypatch):
    monkeypatch.setattr(schemas, "FOLDER", tmp_path)
    pages = {
        url.removeprefix(copilot_schemas.HOST): (200, Text('\ufeff{"type": "object"}'))
        for _kind, _version, url in copilot_schemas.wanted()
    }
    session, _adapter = fake_session(routes(pages))
    with ApiClient(copilot_schemas.HOST, None, session=session) as api:
        index = copilot_schemas.read(api, date(2026, 12, 20))
    entry = index["schemas"][0]
    assert entry["read"] == "2026-12-20"
    assert (tmp_path / entry["file"]).read_text("utf-8") == '\ufeff{"type": "object"}'
    assert len(index["schemas"]) == len(list(copilot_schemas.wanted()))


def test_a_web_page_in_place_of_a_schema_stops_the_reading(tmp_path, monkeypatch):
    monkeypatch.setattr(schemas, "FOLDER", tmp_path)
    pages = {
        url.removeprefix(copilot_schemas.HOST): (200, Text("<html>Not found</html>"))
        for _kind, _version, url in copilot_schemas.wanted()
    }
    session, _adapter = fake_session(routes(pages))
    with (
        ApiClient(copilot_schemas.HOST, None, session=session) as api,
        pytest.raises(SystemExit, match="a web page, not a schema"),
    ):
        copilot_schemas.read(api, date(2026, 12, 20))
