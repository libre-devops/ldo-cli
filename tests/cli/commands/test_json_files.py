import io
import json
import re
from pathlib import Path

import pytest
import yaml

from fakes.logicapps import SCHEMA
from fakes.tenant import runner
from libre_devops_helpers.cli import app
from libre_devops_helpers.cli.commands import json_files
from libre_devops_helpers.core.errors import InputError, NotFoundError

ANSI = re.compile(r"\x1b\[[0-9;]*m")
DOCUMENT = {"value": [{"id": "1", "displayName": "Ana", "tags": []}], "count": 1, "city": "Zürich"}
RULE = {
    "display_name": "Certutil download",
    "query": 'DeviceProcessEvents\n| where FileName =~ "certutil.exe"',
    "alert": {
        "severity": "medium",
        "mitre": [{"tactic": "CommandAndControl"}, {"tactic": "Execution"}],
    },
}


def _write(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# show ------------------------------------------------------------------------------------


def test_json_from_stdin_is_indented_and_plain_when_piped():
    result = runner.invoke(app, ["json", "show"], input=json.dumps(DOCUMENT))
    assert result.exit_code == 0, result.output
    assert result.stdout == json.dumps(DOCUMENT, indent=2, ensure_ascii=False) + "\n"
    assert "\x1b[" not in result.stdout


def test_colour_can_be_forced_and_changes_nothing_but_colour():
    result = runner.invoke(
        app, ["json", "show", "--colour", "--sort-keys"], input=json.dumps(DOCUMENT)
    )
    assert "\x1b[" in result.stdout
    expected = json.dumps(DOCUMENT, indent=2, sort_keys=True, ensure_ascii=False)
    assert ANSI.sub("", result.stdout) == expected + "\n"


def test_json_lines_come_out_one_document_each_and_compact():
    lines = '{"a": 1}\n\n{"b": [1, 2]}\n'
    result = runner.invoke(app, ["json", "show", "--compact"], input=lines)
    assert result.stdout.splitlines() == ['{"a":1}', '{"b":[1,2]}']


def test_a_file_is_read_and_its_indent_chosen(tmp_path):
    path = _write(tmp_path, "users.json", json.dumps({"a": {"b": 1}}))
    result = runner.invoke(app, ["json", "show", str(path), "--indent", "4"])
    assert result.stdout == json.dumps({"a": {"b": 1}}, indent=4) + "\n"
    missing = runner.invoke(app, ["json", "show", str(tmp_path / "nope.json")])
    assert isinstance(missing.exception, InputError)
    assert str(missing.exception).startswith("no such file")


@pytest.mark.parametrize(
    ("text", "message", "hint"),
    [
        ('{"a": 1,,}', "not JSON: Expecting property name", "but more than that is wrong"),
        ('{"a": 1}\nnot json\n', "not JSON: Expecting value at line 2", None),
        ('{"a": NaN}', "not JSON: NaN at line 1, column 7", "--repair fixes NaN and Infinity,"),
        ("{// note\n}", "not JSON:", "--repair fixes comments, and notes each fix"),
        ("   \n", "the input is empty", None),
    ],
    ids=["hopeless", "garbage", "nan", "comment", "empty"],
)
def test_bad_input_says_where_it_broke_and_whether_repairing_would_help(text, message, hint):
    result = runner.invoke(app, ["json", "show"], input=text)
    assert isinstance(result.exception, InputError)
    assert str(result.exception).startswith(message)
    if hint is None:
        assert result.exception.hint is None
    else:
        assert hint in (result.exception.hint or "")


def test_a_bad_file_is_named_in_the_error(tmp_path):
    path = _write(tmp_path, "bad.json", "{'a': 1}")
    result = runner.invoke(app, ["json", "show", str(path)])
    assert str(result.exception).startswith(f"{path}: not JSON")


def test_repair_fixes_what_was_pasted_and_says_what_it_changed_on_stderr():
    result = runner.invoke(
        app, ["json", "show", "--repair", "--compact"], input="{a: True, // why\n'b': [1,],}"
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == '{"a":true,"b":[1]}\n'
    assert result.stderr.splitlines() == [
        "stdin:1:2: quoted the key a",
        "stdin:1:5: True became true",
        "stdin:1:11: removed a comment",
        "stdin:2:1: double-quoted a single-quoted string",
        "stdin:2:8: removed a trailing comma",
        "stdin:2:10: removed a trailing comma",
    ]


def test_a_duplicate_key_is_warned_of_on_stderr():
    result = runner.invoke(app, ["json", "show", "--compact"], input='{"a": 1, "a": 2}')
    assert result.stdout == '{"a":2}\n'
    assert result.stderr.startswith('warning: stdin:1:10: the key "a" again')


def test_expand_unpacks_json_held_in_strings():
    held = {"properties": {"definition": json.dumps({"actions": {}})}}
    result = runner.invoke(app, ["json", "show", "--expand", "--compact"], input=json.dumps(held))
    assert result.stdout == '{"properties":{"definition":{"actions":{}}}}\n'
    assert "expanded 1 string(s) holding JSON" in result.stderr


def test_nothing_piped_on_a_terminal_explains_how_to_use_it(monkeypatch):
    terminal = io.StringIO()
    terminal.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", terminal)
    with pytest.raises(InputError) as caught:
        json_files._read(Path("-"))
    assert "| ldo json show" in (caught.value.hint or "")


def test_an_unreadable_file_is_an_input_error(tmp_path):
    path = tmp_path / "latin.json"
    path.write_bytes(b'{"a": "\xff"}')
    with pytest.raises(InputError, match="cannot read"):
        json_files._read(path)


def test_yaml_reads_back_as_the_json_it_came_from():
    result = runner.invoke(app, ["json", "show", "--yaml"], input=json.dumps(DOCUMENT))
    assert result.exit_code == 0, result.output
    assert yaml.safe_load(result.stdout) == DOCUMENT
    assert "\x1b[" not in result.stdout


def test_yaml_documents_from_json_lines_are_separated_and_can_be_coloured():
    result = runner.invoke(
        app, ["json", "show", "--yaml", "--sort-keys"], input='{"b":1,"a":2}\n{"c":3}\n'
    )
    assert result.stdout == "a: 2\nb: 1\n---\nc: 3\n"
    assert list(yaml.safe_load_all(result.stdout)) == [{"a": 2, "b": 1}, {"c": 3}]
    coloured = runner.invoke(
        app, ["json", "show", "--yaml", "--colour"], input=json.dumps(DOCUMENT)
    )
    assert "\x1b[" in coloured.stdout
    assert yaml.safe_load(ANSI.sub("", coloured.stdout)) == DOCUMENT


def test_yaml_has_no_compact_form():
    result = runner.invoke(app, ["json", "show", "--yaml", "--compact"], input="{}")
    assert isinstance(result.exception, InputError)


# get -------------------------------------------------------------------------------------


def test_get_writes_text_as_it_is_so_a_query_pipes_straight_on(tmp_path):
    path = _write(tmp_path, "rule.json", json.dumps(RULE))
    result = runner.invoke(app, ["json", "get", str(path), "query"])
    assert result.exit_code == 0, result.output
    assert result.stdout == RULE["query"] + "\n"


def test_get_writes_anything_else_as_json_pretty_alone_and_one_per_line_when_many():
    text = json.dumps(RULE)
    alone = runner.invoke(app, ["json", "get", "-", "alert.mitre[0]"], input=text)
    assert alone.stdout == '{\n  "tactic": "CommandAndControl"\n}\n'
    many = runner.invoke(app, ["json", "get", "-", "alert.mitre[]"], input=text)
    assert many.stdout.splitlines() == [
        '{"tactic": "CommandAndControl"}',
        '{"tactic": "Execution"}',
    ]
    each = runner.invoke(app, ["json", "get", "-", "alert.mitre[].tactic"], input=text)
    assert each.stdout.splitlines() == ["CommandAndControl", "Execution"]


def test_get_reads_each_of_several_documents():
    lines = '{"level": "warn"}\n{"other": 1}\n{"level": "error"}\n'
    result = runner.invoke(app, ["json", "get", "-", "level"], input=lines)
    assert result.stdout.splitlines() == ["warn", "error"]


def test_get_says_what_is_there_when_nothing_is():
    result = runner.invoke(app, ["json", "get", "-", "qurey"], input=json.dumps(RULE))
    assert isinstance(result.exception, NotFoundError)
    assert str(result.exception) == "nothing at qurey"
    assert "display_name, query, alert" in (result.exception.hint or "")


def test_a_bad_path_is_refused_before_anything_is_read():
    result = runner.invoke(app, ["json", "get", "-", "a..b"], input="not even json")
    assert isinstance(result.exception, InputError)
    assert "field path" in str(result.exception)


def test_get_can_reach_inside_json_held_in_a_string():
    held = json.dumps({"definition": json.dumps({"actions": {"Compose": {"type": "Compose"}}})})
    plain = runner.invoke(app, ["json", "get", "-", "definition.actions"], input=held)
    assert isinstance(plain.exception, NotFoundError)
    expanded = runner.invoke(
        app, ["json", "get", "-", "definition.actions", "--expand"], input=held
    )
    assert json.loads(expanded.stdout) == {"Compose": {"type": "Compose"}}


def test_get_from_a_folder_is_a_table_of_each_file(tmp_path):
    _write(tmp_path, "identity/a.json", json.dumps(RULE))
    _write(tmp_path, "endpoint/b.json", json.dumps({**RULE, "alert": {"severity": "high"}}))
    _write(tmp_path, "endpoint/none.json", "{}")
    _write(tmp_path, "notes.txt", "not json")
    result = runner.invoke(app, ["json", "get", str(tmp_path), "alert.severity"])
    assert result.exit_code == 0, result.output
    rows = [line.split() for line in result.stdout.splitlines()[2:]]
    assert rows == [
        [str(tmp_path / "endpoint/b.json"), "alert.severity", "high"],
        [str(tmp_path / "identity/a.json"), "alert.severity", "medium"],
    ]
    assert "nothing at alert.severity in 1 file(s)" in result.stderr


def test_get_with_output_gives_records_for_scripts(tmp_path):
    path = _write(tmp_path, "rule.json", json.dumps(RULE))
    result = runner.invoke(app, ["json", "get", str(path), "alert.mitre[0]", "-o", "json"])
    assert json.loads(result.stdout) == [
        {"file": str(path), "path": "alert.mitre[0]", "value": {"tactic": "CommandAndControl"}}
    ]


def test_get_from_a_folder_with_nothing_there_is_not_found(tmp_path):
    _write(tmp_path, "a.json", "{}")
    result = runner.invoke(app, ["json", "get", str(tmp_path), "query"])
    assert isinstance(result.exception, NotFoundError)
    assert str(result.exception) == "nothing at query in 1 file(s)"


def test_a_folder_with_no_json_is_an_input_error(tmp_path):
    _write(tmp_path, "notes.txt", "hello")
    result = runner.invoke(app, ["json", "get", str(tmp_path), "query"])
    assert str(result.exception) == f"no .json files under {tmp_path}"


# check -----------------------------------------------------------------------------------


def test_check_passes_clean_json_and_says_so(tmp_path):
    path = _write(tmp_path, "ok.json", json.dumps(DOCUMENT))
    result = runner.invoke(app, ["json", "check", str(path)])
    assert result.exit_code == 0, result.output
    assert "1 file(s): 0 error(s), 0 warning(s)" in result.stderr


def test_check_lists_each_problem_with_its_place_and_exits_3_on_an_error(tmp_path):
    _write(tmp_path, "ok.json", "{}")
    _write(tmp_path, "deep/bad.json", "{\n  // note\n  'a': 1\n}")
    result = runner.invoke(app, ["json", "check", str(tmp_path), "-o", "json"])
    assert result.exit_code == 3
    assert json.loads(result.stdout) == [
        {
            "file": str(tmp_path / "deep/bad.json"),
            "line": 2,
            "column": 3,
            "severity": "error",
            "rule": "comment",
            "message": "a comment: JSON has none",
        },
        {
            "file": str(tmp_path / "deep/bad.json"),
            "line": 3,
            "column": 3,
            "severity": "error",
            "rule": "single-quote",
            "message": "a single-quoted string: JSON strings take double quotes",
        },
    ]
    assert "2 file(s): 2 error(s), 0 warning(s)" in result.stderr
    assert "'ldo json show --repair' fixes 2 of the errors" in result.stderr


def test_warnings_alone_pass_unless_strict():
    text = '{"a": 1, "A": 2}'
    relaxed = runner.invoke(app, ["json", "check", "-"], input=text)
    assert relaxed.exit_code == 0, relaxed.output
    assert "case-only-key" in relaxed.stdout
    assert "stdin" in relaxed.stdout
    strict = runner.invoke(app, ["json", "check", "-", "--strict"], input=text)
    assert strict.exit_code == 3


def test_check_sees_a_byte_order_mark_that_show_reads_past(tmp_path):
    path = tmp_path / "bom.json"
    path.write_bytes(b'\xef\xbb\xbf{"a": 1}')
    assert runner.invoke(app, ["json", "show", str(path), "--compact"]).stdout == '{"a":1}\n'
    result = runner.invoke(app, ["json", "check", str(path)])
    assert "byte-order-mark" in result.stdout
    assert result.exit_code == 0


def test_check_with_a_schema_places_what_each_file_breaks_of_it(tmp_path):
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"status": {"enum": ["enabled", "disabled"]}},
    }
    schema_file = _write(tmp_path, "rule.schema.json", json.dumps(schema))
    _write(tmp_path, "rules/a.json", '{\n  "status": "Enabled",\n  "statuss": 1\n}\n')
    _write(tmp_path, "rules/b.json", '{"status": "enabled",}')
    folder = str(tmp_path / "rules")
    result = runner.invoke(
        app, ["json", "check", folder, "--schema", str(schema_file), "-o", "json"]
    )
    assert result.exit_code == 3, result.output
    rows = [
        (Path(row["file"]).name, row["line"], row["column"], row["rule"], row["message"])
        for row in json.loads(result.stdout)
    ]
    assert rows == [
        (
            "a.json",
            2,
            13,
            "schema-enum",
            "status: Enabled is not one of enabled or disabled: did you mean enabled?",
        ),
        ("a.json", 3, 3, "schema-unknown-key", "statuss: not a key here: did you mean status?"),
        ("b.json", 1, 21, "trailing-comma", "a trailing comma"),
    ]


def test_check_with_schema_wdl_checks_a_bare_logic_app_definition(tmp_path):
    text = (
        f'{{"$schema": "{SCHEMA}", "contentVersion": "1.0.0.0",\n'
        '  "actions": {"Call": {"type": "Htpp"}}\n}\n'
    )
    definition = _write(tmp_path, "router.json", text)
    result = runner.invoke(app, ["json", "check", str(definition), "--schema", "wdl", "-o", "json"])
    assert result.exit_code == 3, result.output
    [row] = json.loads(result.stdout)
    assert (row["line"], row["column"], row["rule"]) == (2, 32, "schema-one-of")
    assert row["message"].startswith("actions.Call.type: Htpp is not one of ApiConnection, ")
    assert row["message"].endswith(" Xslt or JavaScriptCode: did you mean Http?")


def test_a_schema_file_named_wdl_is_named_as_a_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write(tmp_path, "wdl", '{"type": "array"}')
    result = runner.invoke(app, ["json", "check", "-", "--schema", "./wdl"], input="{}")
    assert result.exit_code == 3, result.output
    assert "the document: should be a list, but is a map" in result.stdout


def test_check_refuses_a_schema_it_cannot_use(tmp_path):
    schema = _write(tmp_path, "rule.schema.json", '{"prefixItems": [true]}')
    result = runner.invoke(app, ["json", "check", "-", "--schema", str(schema)], input="[]")
    assert isinstance(result.exception, InputError), result.output
    assert str(result.exception) == (
        f"cannot use the schema {schema}: prefixItems, which this does not check (#/prefixItems)"
    )


# merge -----------------------------------------------------------------------------------

BASE = {"rule": {"frequency": "PT1H", "severity": "medium"}, "actions": [{"name": "a", "v": 1}]}


def _merge(tmp_path, *overlays, args=(), stdin=None):
    files = [str(_write(tmp_path, "base.json", json.dumps(BASE)))]
    for number, overlay in enumerate(overlays, start=1):
        files.append(str(_write(tmp_path, f"over{number}.json", json.dumps(overlay))))
    return runner.invoke(app, ["json", "merge", *files, *args], input=stdin)


def test_merge_lays_each_file_over_the_last_and_writes_the_result(tmp_path):
    result = _merge(tmp_path, {"rule": {"frequency": "PT0S"}}, {"rule": {"severity": "high"}})
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "rule": {"frequency": "PT0S", "severity": "high"},
        "actions": [{"name": "a", "v": 1}],
    }
    assert result.stdout.startswith('{\n  "rule": {\n    "frequency"')


def test_merge_writes_as_show_does(tmp_path):
    result = _merge(tmp_path, {"b": 1}, args=["--compact", "--sort-keys"])
    assert result.stdout == (
        '{"actions":[{"name":"a","v":1}],"b":1,"rule":{"frequency":"PT1H","severity":"medium"}}\n'
    )
    as_yaml = _merge(tmp_path, {"b": "12:30"}, args=["--yaml"])
    assert yaml.safe_load(as_yaml.stdout)["b"] == "12:30"


def test_merge_as_a_patch_deletes_what_is_null(tmp_path):
    result = _merge(tmp_path, {"rule": {"severity": None}, "actions": None}, args=["--patch"])
    assert json.loads(result.stdout) == {"rule": {"frequency": "PT1H"}}
    deep = _merge(tmp_path, {"rule": {"severity": None}})
    assert json.loads(deep.stdout)["rule"] == {"frequency": "PT1H", "severity": None}


def test_merge_lists_by_key(tmp_path):
    overlay = {"actions": [{"name": "a", "v": 2}, {"name": "b", "v": 3}]}
    result = _merge(tmp_path, overlay, args=["--lists", "by-key=name"])
    assert json.loads(result.stdout)["actions"] == [{"name": "a", "v": 2}, {"name": "b", "v": 3}]
    replaced = _merge(tmp_path, overlay)
    assert json.loads(replaced.stdout)["actions"] == overlay["actions"]


def test_merge_refuses_a_list_mode_it_has_not_got(tmp_path):
    result = _merge(tmp_path, {}, args=["--lists", "sideways"])
    assert isinstance(result.exception, InputError)
    assert "by-key=FIELD" in (result.exception.hint or "")
    patched = _merge(tmp_path, {}, args=["--lists", "append", "--patch"])
    assert "always replaces lists" in str(patched.exception)


def test_merge_strict_names_each_unknown_key_and_its_file_and_exits_3(tmp_path):
    result = _merge(
        tmp_path, {"rule": {"frequncy": "PT0S"}}, {"owner": None}, args=["--strict", "--patch"]
    )
    assert result.exit_code == 3
    assert result.stdout == ""
    over1, over2 = tmp_path / "over1.json", tmp_path / "over2.json"
    assert f"error: {over1}: adds rule.frequncy, which nothing before had" in result.stderr
    assert f"error: {over2}: deletes owner, which is not there" in result.stderr
    assert "spelling" in result.stderr
    assert _merge(tmp_path, {"rule": {"frequency": "PT0S"}}, args=["--strict"]).exit_code == 0


def test_merge_changes_say_what_each_file_did(tmp_path):
    result = _merge(
        tmp_path,
        {"rule": {"frequency": "PT0S"}, "owner": "secops"},
        {"rule": {"severity": None}},
        args=["--patch", "--changes", "-o", "json"],
    )
    assert result.exit_code == 0, result.output
    over1, over2 = str(tmp_path / "over1.json"), str(tmp_path / "over2.json")
    assert json.loads(result.stdout) == [
        {
            "path": "rule.frequency",
            "change": "changed",
            "from": "PT1H",
            "to": "PT0S",
            "file": over1,
        },
        {"path": "owner", "change": "added", "from": None, "to": "secops", "file": over1},
        {"path": "rule.severity", "change": "removed", "from": "medium", "to": None, "file": over2},
    ]
    assert "1 added, 1 changed, 1 removed" in result.stderr


def test_merge_changes_as_a_table_show_a_dash_for_what_was_not_there(tmp_path):
    result = _merge(tmp_path, {"owner": "secops", "rule": {"severity": "high"}}, args=["--changes"])
    lines = result.stdout.splitlines()
    assert lines[0].split() == ["PATH", "CHANGE", "FROM", "TO", "FILE"]
    assert lines[2].split() == ["owner", "added", "-", "secops", str(tmp_path / "over1.json")]
    assert lines[3].split() == [
        "rule.severity",
        "changed",
        "medium",
        "high",
        str(tmp_path / "over1.json"),
    ]


def test_merge_output_needs_changes(tmp_path):
    result = _merge(tmp_path, {}, args=["-o", "json"])
    assert isinstance(result.exception, InputError)
    assert "needs --changes" in str(result.exception)


def test_merge_names_each_document_of_a_file_holding_several(tmp_path):
    result = _merge(tmp_path, args=["-", "--changes", "-o", "json"], stdin='{"a": 1}\n{"a": 2}\n')
    files = [record["file"] for record in json.loads(result.stdout)]
    assert files == ["stdin (document 1)", "stdin (document 2)"]


def test_merge_reads_stdin_once_and_no_folders(tmp_path):
    twice = runner.invoke(app, ["json", "merge", "-", "-"], input="{}")
    assert str(twice.exception) == "stdin can be read only once"
    folder = runner.invoke(app, ["json", "merge", str(tmp_path)])
    assert "is a folder: merge takes files, in the order they apply" in str(folder.exception)
    assert "overlays/*.json" in (folder.exception.hint or "")


def test_merge_repairs_and_expands_each_file_as_asked(tmp_path):
    base = _write(tmp_path, "base.json", "{'a': 1, // note\n}")
    held = _write(tmp_path, "held.json", json.dumps({"d": json.dumps({"x": 1})}))
    refused = runner.invoke(app, ["json", "merge", str(base), str(held)])
    assert "--repair fixes" in (refused.exception.hint or "")
    result = runner.invoke(
        app, ["json", "merge", str(base), str(held), "--repair", "--expand", "-c"]
    )
    assert result.stdout == '{"a":1,"d":{"x":1}}\n'
    assert f"{base}:1:2: double-quoted a single-quoted string" in result.stderr
