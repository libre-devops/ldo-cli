"""tfpolicy run on each folder of policies, and what is found when it says no."""

from dataclasses import replace
from pathlib import Path

import pytest

from fakes.terraform import FakeTools
from fakes.tfpolicy import BAD, GOOD, MODULE, NONSENSE, policy, policytest, write_policies
from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.terraform.policy import runs
from libre_devops_helpers.terraform.policy.files import find
from libre_devops_helpers.terraform.policy.runs import Settings, run_tests, validate
from libre_devops_helpers.terraform.tools import tfpolicy

NOT_VALID = policy(condition=f"{NONSENSE} == 1")


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """The fake tfpolicy, with an empty current folder so that paths are as someone types
    them."""
    monkeypatch.chdir(tmp_path)
    return FakeTools("tfpolicy")


def tool(tools):
    return tfpolicy(which=tools.find, runner=tools.run)


def rows(report):
    return [
        (finding.check, finding.path.as_posix(), finding.line, finding.rule)
        for finding in report.findings
    ]


def test_validate_runs_once_for_each_folder_that_holds_policies(tools):
    write_policies(
        Path(),
        {
            "policies/a.policy.hcl": policy(),
            "policies/deep/b.policy.hcl": NOT_VALID,
            "policies/none/README.md": "",
            "policies/last/c.policy.hcl": NOT_VALID,
        },
    )
    report = validate(tool(tools), find(), Settings(stage="setup"))
    assert rows(report) == [
        ("validate", "policies/deep", None, "not_valid"),
        ("validate", "policies/last", None, "not_valid"),
    ]
    assert {finding.message for finding in report.findings} == {
        "policies are not valid, or could not be checked (exit 1). Put right what tfpolicy says."
    }
    # Its results, then what is wrong, without the colour.
    assert report.said == (
        "Failure!\nError: b.policy.hcl is not valid",
        "Failure!\nError: c.policy.hcl is not valid",
    )
    folders = [Path("policies"), Path("policies/deep"), Path("policies/last")]
    assert tools.calls == [
        ["/usr/bin/tfpolicy", "validate", f"--policies={folder}", "--evaluation-stage=setup"]
        for folder in folders
    ]


def test_tests_get_the_stage_and_the_inputs_also_in_the_copies(tools):
    write_policies(Path())
    Path("in.tfvars").write_text("a = 1\n", encoding="utf-8")
    settings = Settings("plan", ("a=b=c", "d="), Path("in.tfvars"))
    report = run_tests(tool(tools), find(), settings)
    assert report.findings == ()
    assert tools.calls[0] == [
        "/usr/bin/tfpolicy",
        "test",
        "--policies=policies",
        "--tests=tests",
        "--evaluation-stage=plan",
        "--input=a=b=c",
        "--input=d=",
        "--input-file=in.tfvars",
    ]
    assert len(tools.calls) == 4  # as it is, then in a copy: untouched, true and false
    assert {tuple(call[4:]) for call in tools.calls} == {tuple(tools.calls[0][4:])}


def test_what_is_wrong_with_the_tests_is_found_folder_by_folder(tools):
    write_policies(
        Path(),
        {
            "policies/fail/a.policy.hcl": policy(),
            "policies/gap/a.policy.hcl": policy(),
            "policies/good/a.policy.hcl": policy(),
            "policies/none/a.policy.hcl": policy(),
            "tests/fail/a.policytest.hcl": policytest(GOOD.replace('"5.2.0"', "null"), BAD),
            "tests/gap/a.policytest.hcl": policytest(BAD),
            "tests/good/a.policytest.hcl": policytest(GOOD, BAD),
            "tests/lost/a.policytest.hcl": policytest(),
        },
    )
    report = run_tests(tool(tools), find(), Settings())
    assert rows(report) == [
        ("test", "policies/fail", None, "tests_fail"),
        ("test", "policies/gap/a.policy.hcl", 5, "condition_can_be_false"),
        ("test", "policies/none", None, "no_tests"),
        ("test", "tests/lost/a.policytest.hcl", None, "tests_never_run"),
    ]
    assert report.said == (
        f"""\
 # a.policytest.hcl... running
   # module.{MODULE}...
fail
   # module.{MODULE}...
pass
 # a.policytest.hcl... fail
Error: versioned is not as expected""",
    )
    assert report.errors == ()
    said = {finding.rule: finding.message for finding in report.findings}
    none = Path("tests/none")
    assert said["tests_fail"] == (
        "tests fail, or could not be run (exit 1). Put right what tfpolicy says."
    )
    assert said["no_tests"].endswith(f"Add a file ending .policytest.hcl in {none}.")
    assert "Move it to the same place below tests as its policies have" in said["tests_never_run"]


def test_policies_whose_tests_only_a_link_leads_to_are_told_so(tools):
    write_policies(Path())
    write_policies(Path(), {"policies/net/deep/a.policy.hcl": policy()})
    link = Path("tests/net")
    report = run_tests(tool(tools), replace(find(), links=(link, Path("tests/x"))), Settings())
    assert rows(report) == [("test", "policies/net/deep", None, "no_tests")]
    assert report.findings[0].message == (
        f"there are no tests for these policies. {link} is a link, which is not followed."
    )


def test_a_lost_test_beside_the_policies_is_told_to_go_to_them(tools):
    write_policies(Path(), {"p/a.policy.hcl": policy(), "p/lost/a.policytest.hcl": policytest()})
    report = run_tests(tool(tools), find(Path("p")), Settings())
    assert rows(report)[-1] == ("test", "p/lost/a.policytest.hcl", None, "tests_never_run")
    assert report.findings[-1].message.endswith("Move it beside the policies it tests.")


def test_an_error_in_the_proof_of_one_folder_leaves_the_others_checked(tools, monkeypatch):
    names = ("a", "b", "c")
    write_policies(Path(), {f"policies/{name}/x.policy.hcl": policy() for name in names})
    write_policies(Path(), {f"tests/{name}/x.policytest.hcl": policytest(GOOD) for name in names})
    prove = runs.prove

    def sometimes(folder, run):
        if folder.path.name == "b":
            raise CommandError("the registry did not answer", hint="ask again")
        return prove(folder, run)

    monkeypatch.setattr(runs, "prove", sometimes)
    report = run_tests(tool(tools), find(), Settings())
    assert rows(report) == [
        ("test", "policies/a/x.policy.hcl", 5, "condition_can_be_true"),
        ("test", "policies/c/x.policy.hcl", 5, "condition_can_be_true"),
    ]
    (error,) = report.errors
    assert str(error) == f"{Path('policies/b')}: the registry did not answer"
    assert error.hint == "ask again"


def test_a_tool_that_cannot_be_run_is_an_error_for_the_whole_run(tools):
    write_policies(Path())

    def refuse(cmd, **_):
        raise PermissionError(13, "Permission denied")

    tools.run = refuse
    for start in (validate, run_tests):
        with pytest.raises(CommandError, match="tfpolicy could not be run: Permission denied"):
            start(tool(tools), find(), Settings())


def test_an_input_file_that_is_not_there_is_an_error(tools):
    for path, message in ((Path("none.tfvars"), "no such file"), (Path(), "not a file")):
        with pytest.raises(InputError, match=message) as raised:
            Settings(input_file=path)
        assert raised.value.hint
