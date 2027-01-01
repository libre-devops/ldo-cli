"""The shared cases of the coverage check, met by the library.

Each case that is not an error was held against schema_coverage.py, the script every module
carried before this check, run with python-hcl2 8.2.0 and the newer of its two versions (the
AWS modules'): the problems, their order and the counts are the script's. Four things are
this check's own: the messages; the warning for a resource type the schema lacks, which the
script passed over in silence; a connection block, which the script called unknown though it
is Terraform's own; and a folder with no .tf files, which is an error here.
"""

import os

import pytest

from fakes.shared_cases import ids
from fakes.terraform import COVERAGE, COVERAGE_SCHEMA, EXAMPLE, PAUSE, coverage_case, write_case
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.coverage import (
    FILE,
    MISSING,
    STALE,
    Problem,
    Report,
    check,
    read_schema,
)

SCHEMA = read_schema(COVERAGE_SCHEMA, versions={EXAMPLE: "1.2.3"})
FOUND = [case for case in COVERAGE["cases"] if "error" not in case]
BROKEN = [case for case in COVERAGE["cases"] if "error" in case]


def shape(report, folder):
    """A report as the cases write it."""
    return {
        "problems": [
            {
                "file": problem.file.relative_to(folder).as_posix(),
                "line": problem.line,
                "resource": problem.resource,
                "kind": problem.kind,
                "path": problem.path,
                "provider": problem.provider,
                "message": problem.message,
            }
            for problem in report.problems
        ],
        "checked": report.checked,
        "excluded": report.excluded,
        "left_out": report.left_out,
        "providers": list(report.providers),
        "warnings": list(report.warnings),
        "summary": report.summary,
    }


@pytest.mark.parametrize("case", FOUND, ids=ids(FOUND))
def test_a_module_is_held_against_the_schema(case, tmp_path):
    folder = write_case(tmp_path, case)
    expected = {key: case[key] for key in shape(Report(folder), folder)}
    assert shape(check(folder, SCHEMA), folder) == expected


@pytest.mark.parametrize("case", BROKEN, ids=ids(BROKEN))
def test_a_module_that_cannot_be_checked_says_why(case, tmp_path):
    folder = write_case(tmp_path, case)
    with pytest.raises(InputError) as caught:
        check(folder, SCHEMA)
    said = str(caught.value).replace(f"{folder}{os.sep}", "").replace(str(folder), ".")
    assert said == case["error"]
    assert caught.value.hint


def test_the_cases_cover_every_kind_of_problem():
    kinds = {problem["kind"] for case in FOUND for problem in case["problems"]}
    assert kinds == {"missing", "deprecated", "unknown", "no_timeouts", "stale_exclusion"}


def test_a_problem_names_the_file_the_line_and_the_resource(tmp_path):
    folder = write_case(tmp_path, coverage_case("arguments and blocks never set, and no timeouts"))
    first = check(folder, SCHEMA).problems[0]
    assert first == Problem(
        folder / "main.tf",
        1,
        "example_bucket.this",
        MISSING,
        "region",
        EXAMPLE,
        "the provider has it and the module never sets it: expose it, or list it in "
        ".schema-coverage.yaml with the reason",
    )


def test_a_stale_exclusion_is_a_problem_of_the_exclusions_file(tmp_path):
    folder = write_case(tmp_path, coverage_case("an exclusion that hides nothing says why"))
    stale = {problem.path: problem for problem in check(folder, SCHEMA).problems}
    assert {problem.kind for problem in stale.values()} == {STALE}
    assert {(problem.file, problem.line, problem.resource) for problem in stale.values()} == {
        (folder / FILE, None, None)
    }
    assert stale["example_bucket.region"].message == (
        "it is excluded but is not a gap any more: remove the entry"
    )
    assert "names no resource" in stale["example_queue.delay"].message
    assert "has no such argument or block" in stale["example_bucket.this.region"].message
    assert "leaving that out is no gap" in stale["example_bucket.acl"].message


def test_the_providers_of_the_resources_checked_come_with_the_versions_known(tmp_path):
    case = coverage_case("a second provider's resources are checked, and Terraform's own is not")
    report = check(write_case(tmp_path, case), SCHEMA)
    assert report.providers == {EXAMPLE: "1.2.3", PAUSE: None}


def test_the_summary_is_worded_as_the_script_worded_it(tmp_path):
    case = coverage_case("exclusions hide what is missing, for every resource of the type")
    assert check(write_case(tmp_path, case), SCHEMA).summary == (
        "schema coverage: 2 resource blocks checked, 2 problems, 5 documented exclusions, "
        "4 deprecated arguments left out"
    )


def test_a_file_that_is_not_text_cannot_be_checked(tmp_path):
    (tmp_path / "main.tf").write_bytes(b'resource "example_queue" "this" {\n  name = "\xff"\n}\n')
    with pytest.raises(InputError, match=r"cannot read .*main\.tf"):
        check(tmp_path, SCHEMA)


def test_a_folder_named_like_a_terraform_file_is_not_one(tmp_path):
    (tmp_path / "odd.tf").mkdir()
    (tmp_path / "main.tf").write_text('resource "example_queue" "this" {\n}\n', encoding="utf-8")
    assert check(tmp_path, SCHEMA).checked == 1


def test_a_resource_block_without_its_two_labels_is_passed_over(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "example_queue" {\n}\n\nresource "example_queue" "this" {\n  name = "a"\n}\n',
        encoding="utf-8",
    )
    report = check(tmp_path, SCHEMA)
    assert (report.checked, [problem.line for problem in report.problems]) == (1, [4])
