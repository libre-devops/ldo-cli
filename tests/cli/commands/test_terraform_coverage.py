import json

from fakes.tenant import run
from fakes.terraform import COVERAGE_SCHEMA, EXAMPLE, FakeTools, coverage_case, write_case
from libre_devops_helpers.core.errors import CommandError, InputError

WHOLE = coverage_case("a resource that sets everything, and leaves the deprecated out")
GAPS = coverage_case("arguments and blocks never set, and no timeouts")
STALE = coverage_case("only what is missing can be excluded")
UNKNOWN_TYPE = coverage_case(
    "a resource type the schema lacks is not checked, and a warning says so"
)
SUMMARY = "schema coverage: 1 resource blocks checked, {} problems, 0 documented exclusions, {}"


def coverage(config_file, *args, tools=None):
    tools = tools or FakeTools("terraform")
    return run(config_file, None, ["terraform", "coverage", *args], tools=tools), tools


def schema_file(folder):
    file = folder / "schema.json"
    file.write_text(COVERAGE_SCHEMA, encoding="utf-8")
    return file


def test_the_current_folder_is_held_against_what_terraform_says_of_it(
    config_file, tmp_path, monkeypatch
):
    monkeypatch.chdir(write_case(tmp_path / "module", GAPS, initialised=True))
    result, tools = coverage(config_file, "-o", "json")
    assert result.exit_code == 3, result.output
    assert tools.calls == [["/usr/bin/terraform", "-chdir=.", "providers", "schema", "-json"]]
    rows = json.loads(result.stdout)
    assert [(row["kind"], row["path"]) for row in rows] == [
        ("missing", "region"),
        ("missing", "rule"),
        ("missing", "tags"),
        ("missing", "lifecycle_rule"),
        ("missing", "logging"),
        ("no_timeouts", "timeouts"),
        ("missing", "versioning"),
    ]
    assert rows[0] == {
        "module": ".",
        "file": "main.tf",
        "line": 1,
        "resource": "example_bucket.this",
        "kind": "missing",
        "path": "region",
        "provider": EXAMPLE,
        "provider_version": "1.2.3",
        "message": "the provider has it and the module never sets it: expose it, or list it "
        "in .schema-coverage.yaml with the reason",
    }
    assert f"held against {EXAMPLE} 1.2.3" in result.stderr
    assert SUMMARY.format(7, "2 deprecated arguments left out") in result.stderr


def test_a_module_with_nothing_to_put_right_passes(config_file, tmp_path):
    folder = write_case(tmp_path / "module", WHOLE, initialised=True)
    result, _ = coverage(config_file, str(folder), "-o", "tsv")
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert SUMMARY.format(0, "2 deprecated arguments left out") in result.stderr


def test_a_schema_file_needs_no_tool_and_knows_no_versions(config_file, tmp_path):
    folder = write_case(tmp_path / "module", STALE)
    result, tools = coverage(
        config_file, str(folder), "--schema", str(schema_file(tmp_path)), tools=FakeTools()
    )
    assert result.exit_code == 3, result.output
    assert tools.calls == []
    assert f"held against {EXAMPLE} (version not known)" in result.stderr
    table = result.stdout.splitlines()
    assert table[0].split() == ["FILE", "RESOURCE", "KIND", "PATH", "WHAT", "TO", "DO"]
    assert [line.split()[:4] for line in table[2:]] == [
        [f"{folder / 'main.tf'}:1", "example_bucket.this", "deprecated", "acl"],
        [f"{folder / 'main.tf'}:1", "example_bucket.this", "unknown", "colour"],
        [f"{folder / 'main.tf'}:1", "example_bucket.this", "no_timeouts", "timeouts"],
        [f"{folder / '.schema-coverage.yaml'}", "-", "stale_exclusion", "example_bucket.acl"],
        [f"{folder / '.schema-coverage.yaml'}", "-", "stale_exclusion", "example_bucket.colour"],
        [f"{folder / '.schema-coverage.yaml'}", "-", "stale_exclusion", "example_bucket.timeouts"],
    ]
    assert "only what is missing can be, and this is no_timeouts: add one" in table[-1]


def test_an_entry_of_the_exclusions_file_has_no_line_resource_or_provider(config_file, tmp_path):
    folder = write_case(tmp_path / "module", STALE, initialised=True)
    result, _ = coverage(config_file, str(folder), "-o", "json")
    last = json.loads(result.stdout)[-1]
    assert (last["file"], last["module"]) == (str(folder / ".schema-coverage.yaml"), str(folder))
    assert (last["line"], last["resource"], last["provider"], last["provider_version"]) == (
        None,
        None,
        None,
        None,
    )


def test_several_folders_are_each_held_against_their_own_schema(config_file, tmp_path):
    one = write_case(tmp_path / "one", WHOLE, initialised=True)
    two = write_case(tmp_path / "two", GAPS, initialised=True)
    result, tools = coverage(config_file, str(one), str(two), "-o", "csv")
    assert result.exit_code == 3, result.output
    assert [call[1] for call in tools.calls] == [f"-chdir={one}", f"-chdir={two}"]
    lines = result.stdout.splitlines()
    assert lines[0] == "FILE,RESOURCE,KIND,PATH,WHAT TO DO"
    assert {line.split(",")[0] for line in lines[1:]} == {f"{two / 'main.tf'}:1"}
    assert f"{one}: {SUMMARY.format(0, '2 deprecated')}" in result.stderr
    assert f"{two}: {SUMMARY.format(7, '2 deprecated')}" in result.stderr
    assert f"{two}: held against {EXAMPLE} 1.2.3" in result.stderr


def test_the_rows_can_be_sorted_and_made_unique(config_file, tmp_path):
    folder = write_case(tmp_path / "module", GAPS, initialised=True)
    result, _ = coverage(
        config_file, str(folder), "--sort", "path", "--unique", "kind", "-o", "tsv"
    )
    assert [line.split("\t")[2:4] for line in result.stdout.splitlines()] == [
        ["missing", "lifecycle_rule"],
        ["no_timeouts", "timeouts"],
    ]


def test_a_resource_type_the_schema_lacks_is_warned_of(config_file, tmp_path):
    folder = write_case(tmp_path / "module", UNKNOWN_TYPE, initialised=True)
    result, _ = coverage(config_file, str(folder))
    assert result.exit_code == 3, result.output
    assert "2 resource blocks of type other_thing not checked" in result.stderr
    assert "1 resource block of type another_thing not checked" in result.stderr


def test_tofu_is_asked_when_terraform_is_not_there(config_file, tmp_path):
    folder = write_case(tmp_path / "module", WHOLE, initialised=True)
    result, tools = coverage(config_file, str(folder), tools=FakeTools("tofu"))
    assert result.exit_code == 0, result.output
    assert tools.calls == [["/usr/bin/tofu", f"-chdir={folder}", "providers", "schema", "-json"]]


def test_a_folder_that_is_not_initialised_is_not_initialised_from_here(config_file, tmp_path):
    folder = write_case(tmp_path / "module", WHOLE)
    result, tools = coverage(config_file, str(folder))
    assert result.exit_code == 1
    assert isinstance(result.exception, CommandError)
    assert "Inconsistent dependency lock file" in str(result.exception)
    assert "terraform init -backend=false" in result.exception.hint
    assert len(tools.calls) == 1


def test_without_a_schema_file_terraform_or_tofu_has_to_be_there(config_file, tmp_path):
    folder = write_case(tmp_path / "module", WHOLE)
    result, _ = coverage(config_file, str(folder), tools=FakeTools())
    assert result.exit_code == 1
    assert isinstance(result.exception, CommandError)
    assert str(result.exception) == "neither terraform nor tofu is on PATH"


def test_a_schema_file_that_is_not_there_is_an_error(config_file, tmp_path):
    folder = write_case(tmp_path / "module", WHOLE)
    result, _ = coverage(config_file, str(folder), "--schema", str(tmp_path / "none.json"))
    assert result.exit_code == 1
    assert isinstance(result.exception, InputError)
    assert "cannot read" in str(result.exception)
