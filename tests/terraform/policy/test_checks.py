"""Every check in one go: each whatever the others found, but no tests of policies that are
not valid."""

import pytest

from fakes.terraform import FakeTools
from fakes.tfpolicy import BAD, NONSENSE, policy, policytest, write_policies
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.policy import Report, Settings, check, find
from libre_devops_helpers.terraform.tools import require_formatter, tfpolicy

UNTIDY = policy("Wrong").replace("{\n", "{ \n", 1)


def checked(folder, tools=None, **options):
    tools = tools or FakeTools("terraform", "tfpolicy")
    return check(
        find(folder / "policies"),
        formatter=require_formatter(which=tools.find, runner=tools.run),
        tfpolicy=tfpolicy(which=tools.find, runner=tools.run),
        settings=Settings(),
        **options,
    )


def found(report):
    return [(finding.check, finding.rule) for finding in report.findings]


def test_policies_that_pass_have_no_findings(tmp_path):
    report = checked(write_policies(tmp_path))
    assert report == Report()


def test_every_check_runs_whatever_the_others_found(tmp_path):
    folder = write_policies(
        tmp_path,
        {"policies/modules.policy.hcl": UNTIDY, "tests/modules.policytest.hcl": policytest(BAD)},
    )
    assert found(checked(folder)) == [
        ("fmt", "not_formatted"),
        ("lint", "name_not_snake_case"),
        ("test", "condition_can_be_false"),
    ]
    assert found(checked(folder, exclude=["name_not_snake_case"])) == [
        ("fmt", "not_formatted"),
        ("test", "condition_can_be_false"),
    ]


def test_tests_are_left_out_when_any_folder_of_policies_is_not_valid(tmp_path):
    folder = write_policies(tmp_path)
    write_policies(folder, {"policies/deep/more.policy.hcl": policy("Odd", f"{NONSENSE} == 1")})
    tools = FakeTools("terraform", "tfpolicy")
    report = checked(folder, tools)
    assert found(report) == [("lint", "name_not_snake_case"), ("validate", "not_valid")]
    assert report.said == ("Failure!\nError: more.policy.hcl is not valid",)
    assert report.warnings == ("tests not run, because the policies are not valid",)
    assert not any("test" in call for call in tools.calls)


def test_a_rule_there_is_not_is_refused_before_anything_runs(tmp_path):
    tools = FakeTools("terraform", "tfpolicy")
    with pytest.raises(InputError, match="Unknown rule: nope"):
        checked(write_policies(tmp_path), tools, exclude=["nope"])
    assert tools.calls == []
