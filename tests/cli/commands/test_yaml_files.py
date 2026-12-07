import io
import json
import re
from pathlib import Path

import pytest
import yaml

from fakes.tenant import runner
from libre_devops_helpers.cli import app
from libre_devops_helpers.cli.commands import yaml_files
from libre_devops_helpers.core.errors import InputError, NotFoundError

ANSI = re.compile(r"\x1b\[[0-9;]*m")
PIPELINE = """\
# Shared by every job.
defaults: &defaults
  image: alpine:3
  retry: 2
jobs:
  - name: build
    <<: *defaults
    on: yes
  - name: test
    <<: *defaults
    retry: 0
    at: 12:30
"""
EXPANDED = {
    "defaults": {"image": "alpine:3", "retry": 2},
    "jobs": [
        {"name": "build", "image": "alpine:3", "retry": 2, "on": "yes"},
        {"name": "test", "image": "alpine:3", "retry": 0, "at": "12:30"},
    ],
}


def _error(result) -> Exception:
    """The error a command raised: the runner hands it back rather than printing it."""
    assert isinstance(result.exception, (InputError, NotFoundError)), result.output
    return result.exception


def _write(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# show ------------------------------------------------------------------------------------


def test_yaml_is_shown_as_a_reader_gets_it_plain_when_piped():
    result = runner.invoke(app, ["yaml", "show"], input=PIPELINE)
    assert result.exit_code == 0, result.output
    assert "\x1b[" not in result.stdout
    assert "#" not in result.stdout  # comments are not data
    assert "<<" not in result.stdout  # merges are filled in
    assert yaml.safe_load(result.stdout) == EXPANDED


def test_values_yaml_1_1_reads_differently_are_quoted():
    result = runner.invoke(app, ["yaml", "show"], input="a: yes\nb: 12:30\nc: 010\n")
    assert result.stdout == 'a: "yes"\nb: "12:30"\nc: 10\n'


def test_json_comes_out_typed_as_yaml_1_2_types_it():
    result = runner.invoke(app, ["yaml", "show", "--json"], input=PIPELINE)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == EXPANDED
    assert result.stdout.startswith('{\n  "defaults"')


def test_compact_json_is_a_line_per_document():
    result = runner.invoke(app, ["yaml", "show", "--json", "-c"], input="a: 1\n---\n- b\n")
    assert result.stdout.splitlines() == ['{"a":1}', '["b"]']


def test_compact_needs_json():
    result = runner.invoke(app, ["yaml", "show", "--compact"], input="a: 1\n")
    assert str(_error(result)) == "--compact is for JSON: give --json with it"


def test_documents_are_kept_apart_and_keys_can_be_sorted():
    result = runner.invoke(app, ["yaml", "show", "--sort-keys"], input="b: 1\na: 2\n---\nc: 3\n")
    assert result.stdout == "a: 2\nb: 1\n---\nc: 3\n"


def test_colour_can_be_forced_and_changes_nothing_but_colour(tmp_path):
    path = _write(tmp_path, "pipeline.yml", PIPELINE)
    plain = runner.invoke(app, ["yaml", "show", str(path), "--indent", "4"]).stdout
    result = runner.invoke(app, ["yaml", "show", str(path), "--indent", "4", "--colour"])
    assert "\x1b[" in result.stdout
    assert ANSI.sub("", result.stdout) == plain
    assert "\n    image: " in plain


def test_infinity_is_shown_as_yaml_but_refused_as_json():
    assert runner.invoke(app, ["yaml", "show"], input="a: .inf\n").stdout == "a: .inf\n"
    result = runner.invoke(app, ["yaml", "show", "--json"], input="a: [1, -.inf]\n")
    error = _error(result)
    assert str(error) == "stdin: -.inf at a[1], and JSON has no infinity or NaN"
    assert error.hint == "leave out --json to see it as YAML"


def test_an_error_names_the_file_line_and_column(tmp_path):
    path = _write(tmp_path, "gitlab-ci.yml", "build:\n  script:\n    - !reference [.a, b]\n")
    result = runner.invoke(app, ["yaml", "show", str(path)])
    error = _error(result)
    assert str(error).startswith(f"{path}: the tag !reference at line 3, column 7")
    assert "GitLab's !reference" in error.hint


def test_a_key_given_twice_is_a_warning_with_its_place(tmp_path):
    path = _write(tmp_path, "twice.yaml", "a: 1\nb: 2\na: 3\n")
    result = runner.invoke(app, ["yaml", "show", str(path)])
    assert result.exit_code == 0
    assert f'{path}:3:1: the key "a" again (first at line 1, column 1)' in result.stderr
    assert result.stdout == "a: 3\nb: 2\n"


def test_an_empty_input_is_refused():
    result = runner.invoke(app, ["yaml", "show"], input="# nothing but this\n")
    assert str(_error(result)) == "the input holds no document, only comments"


def test_nothing_piped_on_a_terminal_explains_how_to_use_it(monkeypatch):
    terminal = io.StringIO()
    terminal.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", terminal)
    with pytest.raises(InputError, match="no YAML to read") as caught:
        yaml_files._read(Path("-"))
    assert "yaml show pipeline.yml" in (caught.value.hint or "")


# get -------------------------------------------------------------------------------------


def test_text_comes_out_as_it_is_and_the_rest_as_json(tmp_path):
    path = _write(tmp_path, "pipeline.yml", PIPELINE)
    names = runner.invoke(app, ["yaml", "get", str(path), "jobs[].name"])
    assert names.stdout == "build\ntest\n"
    job = runner.invoke(app, ["yaml", "get", str(path), "jobs[-1]"])
    assert json.loads(job.stdout) == EXPANDED["jobs"][1]
    retries = runner.invoke(app, ["yaml", "get", str(path), "jobs[].retry"])
    assert retries.stdout == "2\n0\n"


def test_each_document_is_looked_in():
    result = runner.invoke(app, ["yaml", "get", "-", "kind"], input="kind: Service\n---\n- a\n")
    assert result.stdout == "Service\n"


def test_nothing_there_is_not_found(tmp_path):
    path = _write(tmp_path, "pipeline.yml", PIPELINE)
    result = runner.invoke(app, ["yaml", "get", str(path), "jobs[0].stage"])
    assert isinstance(_error(result), NotFoundError)


def test_a_lone_infinity_is_written_as_yaml_and_a_nested_one_refused():
    alone = runner.invoke(app, ["yaml", "get", "-", "a"], input="a: .nan\nb: [.inf]\n")
    assert alone.stdout == ".nan\n"
    nested = runner.invoke(app, ["yaml", "get", "-", "b"], input="a: .nan\nb: [.inf]\n")
    assert str(_error(nested)) == "stdin: .inf at b[0], and JSON has no infinity or NaN"


def test_a_folder_is_a_table_of_every_yaml_and_yml_file(tmp_path):
    _write(tmp_path, "a.yml", "on: push\n")
    _write(tmp_path, "nested/b.yaml", "on: [pull_request]\n")
    _write(tmp_path, "nested/c.yaml", "name: no trigger\n")
    _write(tmp_path, "notes.txt", "on: ignored\n")
    result = runner.invoke(app, ["yaml", "get", str(tmp_path), "on", "-o", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {"file": str(tmp_path / "a.yml"), "path": "on", "value": "push"},
        {"file": str(tmp_path / "nested" / "b.yaml"), "path": "on", "value": ["pull_request"]},
    ]
    assert f"nothing at on in 1 file(s): {tmp_path / 'nested' / 'c.yaml'}" in result.stderr


def test_a_folder_with_no_yaml_says_so(tmp_path):
    _write(tmp_path, "a.json", "{}")
    result = runner.invoke(app, ["yaml", "get", str(tmp_path), "."])
    assert str(_error(result)) == f"no .yaml or .yml files under {tmp_path}"


def test_a_table_writes_infinity_as_yaml_but_json_refuses_it():
    table = runner.invoke(app, ["yaml", "get", "-", "a", "-o", "csv"], input="a: -.inf\n")
    assert table.stdout == "FILE,PATH,VALUE\nstdin,a,-.inf\n"
    as_json = runner.invoke(app, ["yaml", "get", "-", "a", "-o", "json"], input="a: -.inf\n")
    assert str(_error(as_json)) == "stdin: -.inf at a, and JSON has no infinity or NaN"


def test_a_path_that_cannot_be_read_says_where():
    result = runner.invoke(app, ["yaml", "get", "-", "a["], input="a: 1\n")
    assert str(_error(result)) == "cannot read the field path 'a[' at character 2"


# check -----------------------------------------------------------------------------------


def test_check_lists_each_problem_with_its_place_and_exits_3_on_an_error(tmp_path):
    _write(tmp_path, "rules/legacy.yaml", "status: on\nreview_by: 2027-01-31\n")
    _write(tmp_path, "rules/broken.yml", "display_name: [unclosed\n")
    _write(tmp_path, "rules/clean.yaml", "status: enabled\n")
    result = runner.invoke(app, ["yaml", "check", str(tmp_path / "rules"), "-o", "json"])
    assert result.exit_code == 3, result.output
    rows = json.loads(result.stdout)
    assert [(Path(row["file"]).name, row["line"], row["rule"]) for row in rows] == [
        ("broken.yml", 1, "not-yaml"),
        ("legacy.yaml", 1, "boolean-word"),
        ("legacy.yaml", 2, "date"),
    ]
    assert rows[0] == {
        "file": str(tmp_path / "rules" / "broken.yml"),
        "line": 1,
        "column": 15,
        "severity": "error",
        "rule": "not-yaml",
        "message": "not YAML: the [ never closed by ]",
    }
    assert "2027-01-31T00:00:00Z" in rows[2]["message"]
    assert "3 file(s): 1 error(s), 2 warning(s)" in result.stderr


def test_check_passes_warnings_unless_strict():
    lenient = runner.invoke(app, ["yaml", "check", "-"], input="on: push\n")
    assert lenient.exit_code == 0, lenient.output
    assert "boolean-word" in lenient.stdout
    strict = runner.invoke(app, ["yaml", "check", "-", "--strict"], input="on: push\n")
    assert strict.exit_code == 3


def test_check_of_clean_yaml_says_so():
    result = runner.invoke(app, ["yaml", "check", "-"], input="a: 'yes'\nb: [1, 2]\n")
    assert result.exit_code == 0, result.output
    assert "1 file(s): 0 error(s), 0 warning(s)" in result.stderr


SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["status"],
    "properties": {
        "status": {"enum": ["enabled", "disabled"]},
        "owner": {"deprecated": True, "description": "Use owners."},
    },
}


def test_check_with_a_schema_places_what_each_file_breaks_of_it(tmp_path):
    schema = _write(tmp_path, "rule.schema.json", json.dumps(SCHEMA))
    _write(tmp_path, "rules/a.yaml", "statuss: enabled\n")
    _write(tmp_path, "rules/b.yaml", "status: Enabled\n")
    _write(tmp_path, "rules/c.yaml", "status: [unclosed\n")
    folder = str(tmp_path / "rules")
    result = runner.invoke(app, ["yaml", "check", folder, "--schema", str(schema), "-o", "json"])
    assert result.exit_code == 3, result.output
    rows = [
        (Path(row["file"]).name, row["line"], row["column"], row["rule"], row["message"])
        for row in json.loads(result.stdout)
    ]
    assert rows == [
        ("a.yaml", 1, 1, "schema-required", "the document: has no status, which it needs"),
        ("a.yaml", 1, 1, "schema-unknown-key", "statuss: not a key here: did you mean status?"),
        (
            "b.yaml",
            1,
            9,
            "schema-enum",
            "status: Enabled is not one of enabled or disabled: did you mean enabled?",
        ),
        ("c.yaml", 1, 9, "not-yaml", "not YAML: the [ never closed by ]"),
    ]


def test_check_with_a_schema_passes_a_deprecated_key_unless_strict(tmp_path):
    schema = str(_write(tmp_path, "rule.schema.json", json.dumps(SCHEMA)))
    text = "status: enabled\nowner: soc\n"
    lenient = runner.invoke(app, ["yaml", "check", "-", "--schema", schema], input=text)
    assert lenient.exit_code == 0, lenient.output
    assert "owner: is deprecated (Use owners)" in lenient.stdout
    strict = runner.invoke(app, ["yaml", "check", "-", "--schema", schema, "--strict"], input=text)
    assert strict.exit_code == 3


def test_check_refuses_a_schema_it_cannot_use_before_reading_any_yaml(tmp_path):
    schema = _write(tmp_path, "rule.schema.json", '{"$ref": "https://example.org/rule.json"}')
    result = runner.invoke(
        app, ["yaml", "check", str(tmp_path / "nowhere.yaml"), "--schema", str(schema)]
    )
    error = _error(result)
    assert str(error).startswith(f"cannot use the schema {schema}: the reference https://")
    assert error.hint == "copy what it names into this schema's $defs, and refer to it there"


def test_check_refuses_a_schema_that_is_not_json(tmp_path):
    schema = _write(tmp_path, "rule.schema.json", "type: object\n")
    result = runner.invoke(app, ["yaml", "check", "-", "--schema", str(schema)], input="a: 1\n")
    assert str(_error(result)).startswith(f"cannot read the schema {schema}: not JSON")
