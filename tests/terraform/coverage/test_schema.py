import json

import pytest

from fakes.terraform import COVERAGE, COVERAGE_SCHEMA, EXAMPLE, LOCK, PAUSE, FakeTools, write_case
from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.core.process import CommandRunner
from libre_devops_helpers.terraform.coverage import (
    Resource,
    Schema,
    dump_schema,
    load_schema,
    locked_versions,
    read_schema,
)

CASE = COVERAGE["cases"][0]


def terraform(name="terraform"):
    tools = FakeTools(name)
    return CommandRunner(name, f"/usr/bin/{name}", runner=tools.run), tools


def test_a_schema_is_its_resource_types_by_name_each_with_its_provider():
    schema = read_schema(COVERAGE_SCHEMA)
    assert sorted(schema.resources) == ["example_bucket", "example_queue", "pause_sleep"]
    queue = schema.resources["example_queue"]
    assert queue.provider == EXAMPLE
    assert sorted(queue.block["attributes"]) == ["delay", "id", "name"]
    assert schema.resources["pause_sleep"].provider == PAUSE


def test_terraforms_own_provider_is_left_out():
    schema = read_schema(COVERAGE_SCHEMA)
    assert "terraform_data" not in schema.resources
    assert list(schema.versions) == [EXAMPLE, PAUSE]


def test_a_schema_does_not_say_which_versions_it_is_of():
    assert read_schema(COVERAGE_SCHEMA).versions == {EXAMPLE: None, PAUSE: None}
    versions = {EXAMPLE: "1.2.3", "registry.terraform.io/hashicorp/other": "9.9.9"}
    assert read_schema(COVERAGE_SCHEMA, versions=versions).versions == {
        EXAMPLE: "1.2.3",
        PAUSE: None,
    }


def test_a_folder_with_no_providers_has_an_empty_schema():
    assert read_schema('{"format_version":"1.0"}') == Schema()
    assert read_schema('{"provider_schemas": {"a/b/c": {}}}') == Schema({}, {"a/b/c": None})
    odd = {"provider_schemas": {"a/b/c": {"resource_schemas": {"c_thing": {}}}}}
    assert read_schema(json.dumps(odd)).resources == {"c_thing": Resource("a/b/c", {})}


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}", '{"resource": {}}', "12"])
def test_what_is_not_a_provider_schema_is_refused(text):
    with pytest.raises(InputError, match="provider schema") as caught:
        read_schema(text)
    assert "terraform providers schema -json" in caught.value.hint


def test_a_schema_is_read_from_a_file_with_or_without_a_byte_order_mark(tmp_path):
    file = tmp_path / "schema.json"
    file.write_text(COVERAGE_SCHEMA, encoding="utf-8-sig")
    assert load_schema(file) == read_schema(COVERAGE_SCHEMA)


def test_a_file_that_cannot_be_read_as_a_schema_is_named(tmp_path):
    missing = tmp_path / "none.json"
    with pytest.raises(InputError, match=r"cannot read .*none\.json"):
        load_schema(missing)
    wide = tmp_path / "wide.json"
    wide.write_text(COVERAGE_SCHEMA, encoding="utf-16")
    with pytest.raises(InputError, match=r"wide\.json is not UTF-8 text"):
        load_schema(wide)
    other = tmp_path / "other.json"
    other.write_text("{}", encoding="utf-8")
    with pytest.raises(InputError, match="the JSON is not a provider schema") as caught:
        load_schema(other)
    assert str(caught.value).startswith(f"{other}: ")
    assert caught.value.hint


def test_terraform_is_asked_in_the_folder_and_the_lock_file_gives_the_versions(tmp_path):
    folder = write_case(tmp_path / "module", CASE, initialised=True)
    tool, tools = terraform()
    schema = dump_schema(tool, folder)
    assert tools.calls == [
        ["/usr/bin/terraform", f"-chdir={folder}", "providers", "schema", "-json"]
    ]
    assert schema.versions == {EXAMPLE: "1.2.3", PAUSE: "0.4.0"}
    assert schema.resources == read_schema(COVERAGE_SCHEMA).resources


def test_a_folder_that_is_not_initialised_says_so_and_is_never_initialised(tmp_path):
    folder = write_case(tmp_path / "module", CASE)
    tool, tools = terraform("tofu")
    with pytest.raises(CommandError) as caught:
        dump_schema(tool, folder)
    assert str(caught.value) == (
        f"tofu has no provider schema for {folder}: Inconsistent dependency lock file"
    )
    assert caught.value.hint == (
        "initialise it first (tofu init -backend=false), or give the schema as a file"
    )
    assert [call[2:] for call in tools.calls] == [["providers", "schema", "-json"]]


def test_a_tool_that_fails_without_a_word_gives_its_exit_code(tmp_path):
    def fails(cmd, **_):
        return type("Ended", (), {"returncode": 2, "stdout": "", "stderr": "Error: \n"})()

    tool = CommandRunner("terraform", "/usr/bin/terraform", runner=fails)
    with pytest.raises(CommandError, match="it ended with exit code 2"):
        dump_schema(tool, tmp_path)


def test_a_tool_that_writes_something_else_gave_no_schema(tmp_path):
    def wrote(cmd, **_):
        return type("Ended", (), {"returncode": 0, "stdout": "Terraform v1", "stderr": ""})()

    tool = CommandRunner("terraform", "/usr/bin/terraform", runner=wrote)
    with pytest.raises(CommandError, match="terraform gave no provider schema for"):
        dump_schema(tool, tmp_path)


def test_the_lock_file_names_the_version_of_each_provider(tmp_path):
    assert locked_versions(tmp_path) == {}
    (tmp_path / ".terraform.lock.hcl").write_text(
        LOCK + '\nprovider "registry.terraform.io/hashicorp/unversioned" {\n}\n\nprovider {\n}\n',
        encoding="utf-8",
    )
    assert locked_versions(tmp_path) == {EXAMPLE: "1.2.3", PAUSE: "0.4.0"}


def test_a_lock_file_that_cannot_be_read_names_no_versions(tmp_path):
    (tmp_path / ".terraform.lock.hcl").write_text('provider "a" {\n', encoding="utf-8")
    assert locked_versions(tmp_path) == {}
