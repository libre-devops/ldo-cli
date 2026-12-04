"""cli.documents: what the json and yaml commands share. The commands' own tests run it
end to end; these are the edges they do not reach."""

import json
from pathlib import Path

import pytest

from libre_devops_helpers.cli import documents
from libre_devops_helpers.core import field_paths
from libre_devops_helpers.core.errors import InputError, NotFoundError


def test_a_missing_file_is_named(tmp_path):
    with pytest.raises(InputError, match="no such file"):
        documents.read_text(tmp_path / "gone.yaml", what="YAML", hint="")


def test_a_file_that_is_not_utf8_cannot_be_read(tmp_path):
    path = tmp_path / "latin.yaml"
    path.write_bytes(b"a: \xff\n")
    with pytest.raises(InputError, match="cannot read"):
        documents.read_text(path, what="YAML", hint="")


def test_files_under_a_folder_are_in_order_and_a_file_is_itself(tmp_path):
    for name in ("b.yml", "a/c.yaml", "a/d.json", "e.yaml"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x: 1\n", encoding="utf-8")
    given = tmp_path / "given.txt"
    found = documents.files_under([tmp_path, given], (".yaml", ".yml"))
    assert found == [tmp_path / "a" / "c.yaml", tmp_path / "b.yml", tmp_path / "e.yaml", given]


def test_a_label_is_the_path_or_stdin():
    assert documents.label(Path("-")) == "stdin"
    assert documents.label(Path("a/b.yaml")) == str(Path("a/b.yaml"))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("text", "text"),
        (float("inf"), ".inf"),
        (float("-inf"), "-.inf"),
        (float("nan"), ".nan"),
        (1.5, "1.5"),
        (None, "null"),
        ({"a": [1, "é"]}, '{"a": [1, "é"]}'),
    ],
)
def test_a_value_is_text_as_it_is_and_the_rest_json(value, expected):
    assert documents.value_text(value) == expected


@pytest.mark.parametrize(
    ("value", "path", "where"),
    [
        (float("inf"), ".", "."),
        ({"a": {"b c": [0, float("nan")]}}, "", 'a["b c"][1]'),
        ([[1], {"x": -float("inf")}], "items", "items[1].x"),
    ],
)
def test_an_infinity_or_nan_is_refused_with_where_it_is(value, path, where):
    with pytest.raises(InputError) as raised:
        documents.refuse_non_finite(value, source="f.yaml", path=path, hint="see it as YAML")
    assert str(raised.value).startswith("f.yaml: ")
    assert f" at {where}, and JSON has no infinity or NaN" in str(raised.value)
    assert raised.value.hint == "see it as YAML"


def test_finite_values_pass_however_deep():
    deep: object = 1.5
    for _ in range(5000):
        deep = [deep]
    documents.refuse_non_finite(deep, source="f", hint="")


def test_nothing_in_any_document_is_not_found():
    steps = field_paths.parse("a")
    assert [match.value for match in documents.matches([{"b": 1}, {"a": 2}], steps)] == [2]
    with pytest.raises(NotFoundError):
        documents.matches([{"b": 1}], steps)


def test_nothing_in_any_file_of_a_table_is_not_found(tmp_path):
    with pytest.raises(NotFoundError, match=r"nothing at a in 2 file\(s\)"):
        documents.get_table(
            [tmp_path / "x", tmp_path / "y"],
            field_paths.parse("a"),
            lambda _file: [{"b": 1}],
            documents.Output.JSON,
        )


def test_a_compact_layout_writes_json_on_one_line(capsys):
    documents.write([{"b": [1, 2]}], documents.Layout(False, True, 2, False, False))
    assert json.loads(capsys.readouterr().out) == {"b": [1, 2]}
