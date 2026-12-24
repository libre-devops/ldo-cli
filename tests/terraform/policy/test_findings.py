"""One line for each thing found."""

from pathlib import Path

from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.terraform.policy import findings
from libre_devops_helpers.terraform.policy.findings import UNTESTED, Finding, Report, join


def test_a_finding_says_where_it_is():
    path = Path("policies/a.policy.hcl")
    assert Finding("lint", path, 3, "enforce_missing", "").place == f"{path}:3"
    assert Finding("lint", path, None, "file_not_read", "").place == str(path)
    assert Report().findings == ()


def test_reports_are_joined_in_their_order():
    first, second = (Finding("lint", Path(name), 1, "enforce_missing", "") for name in "ab")
    problem = CommandError("no answer")
    assert join([]) == Report()
    joined = join(
        [
            Report((first,), ("x",), warnings=("left out",)),
            Report(),
            Report((second,), ("y",), (problem,), ("and this",)),
        ]
    )
    assert joined == Report((first, second), ("x", "y"), (problem,), ("left out", "and this"))


def test_the_names_are_those_that_scripts_look_for():
    names = {
        value for name, value in vars(findings).items() if name.isupper() and name != "UNTESTED"
    }
    assert names == {
        "fmt",
        "lint",
        "validate",
        "test",
        "not_formatted",
        "not_valid",
        "tests_fail",
        "no_tests",
        "tests_never_run",
        "condition_can_be_true",
        "condition_can_be_false",
        "filter_can_be_true",
        "enforces_nothing",
    }
    assert names >= UNTESTED
    assert {"tests_fail", "tests_never_run", "not_valid"} & UNTESTED == set()
