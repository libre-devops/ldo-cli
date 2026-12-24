import csv
import io
import json
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from fakes.tenant import run, usage_error
from fakes.terraform import REFUSED, FakeTools
from fakes.tfpolicy import BAD, GOOD, NONSENSE, policy, policytest, write_policies
from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.terraform.policy import RULES
from libre_devops_helpers.terraform.tools import TERRAFORM_HINT, TFPOLICY_HINT

UNTIDY = policy().replace("{\n", "{ \n", 1)
POLICY_FILE = "policies/modules.policy.hcl"
TEST_FILE = "tests/modules.policytest.hcl"


@pytest.fixture
def ldo(config_file, tmp_path, monkeypatch):
    """Runs a policy command in a module whose policy is proved by its tests, with every tool
    on its PATH unless ``tools`` says otherwise."""
    monkeypatch.chdir(write_policies(tmp_path / "module"))

    def policy_command(*args, tools=None):
        tools = tools or FakeTools("terraform", "tfpolicy")
        return run(config_file, None, ["terraform", "policy", *args], tools=tools)

    return policy_command


def change(name, text):
    write_policies(Path(), {name: text})


def rows(result):
    """What a command printed with -o csv, without the header."""
    return list(csv.reader(io.StringIO(result.stdout)))[1:]


def at(name, line=None):
    """A file's path as this system writes it, with the line after it when there is one."""
    return str(Path(name)) if line is None else f"{Path(name)}:{line}"


@pytest.mark.parametrize("command", ["check", "lint", "validate", "test"])
def test_policies_with_nothing_wrong_exit_0_with_an_empty_list(ldo, command):
    result = ldo(command, "-o", "json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []
    looked_at = "1 folder, 1 policy and 1 test file"
    if command == "validate":
        looked_at = "1 folder and 1 policy"
    assert result.stderr.splitlines() == [f"looked at {looked_at}: no findings"]


def test_check_puts_every_finding_in_one_list(ldo):
    change(POLICY_FILE, UNTIDY.replace('"pinned"', '"Pinned"'))
    change(TEST_FILE, policytest(GOOD))
    result = ldo("check", "-o", "json")
    assert result.exit_code == 3, result.output
    found = json.loads(result.stdout)
    assert [list(finding) for finding in found] == [
        ["check", "file", "line", "rule", "message"]
    ] * len(found)
    assert [
        (finding["check"], finding["file"], finding["line"], finding["rule"]) for finding in found
    ] == [
        ("fmt", at(POLICY_FILE), None, "not_formatted"),
        ("lint", at(POLICY_FILE), 1, "name_not_snake_case"),
        ("test", at(POLICY_FILE), 5, "condition_can_be_true"),
    ]
    assert "looked at 1 folder, 1 policy and 1 test file: 3 findings" in result.stderr


def test_a_table_has_the_line_after_the_file(ldo):
    change(POLICY_FILE, policy("Pinned"))
    result = ldo("lint")
    assert result.exit_code == 3, result.output
    header, _rule, row = result.stdout.splitlines()
    assert header.split() == ["FILE", "RULE", "MESSAGE"]
    assert row.split(maxsplit=2)[:2] == [at(POLICY_FILE, 1), "name_not_snake_case"]
    assert "looked at 1 folder, 1 policy and 1 test file: 1 finding\n" in result.stderr


def test_rows_sort_and_go_out_in_every_shape(ldo):
    change(POLICY_FILE, policy("Pinned", enforce=False))
    result = ldo("lint", "--sort", "rule", "-o", "tsv")
    assert [line.split("\t")[1] for line in result.stdout.splitlines()] == [
        "enforce_missing",
        "name_not_snake_case",
    ]
    assert len(rows(ldo("lint", "--unique", "file", "-o", "csv"))) == 1
    assert "enforce_missing" in ldo("lint", "-o", "html").stdout


def test_what_tfpolicy_says_goes_to_stderr_and_tests_are_left_out(ldo):
    change(POLICY_FILE, policy(condition=f"{NONSENSE} == 1"))
    result = ldo("check", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert [row[:2] for row in rows(result)] == [["policies", "not_valid"]]
    assert result.stderr.splitlines() == [
        "Failure!",
        "Error: modules.policy.hcl is not valid",
        "warning: tests not run, because the policies are not valid",
        "looked at 1 folder, 1 policy and 1 test file: 1 finding",
    ]


def test_a_tfpolicy_that_fails_without_a_word_leaves_no_empty_line(ldo):
    tools = FakeTools("tfpolicy")
    tools.run = lambda cmd, **_: subprocess.CompletedProcess(cmd, 1, "", "\n")
    result = ldo("validate", "-o", "csv", tools=tools)
    assert [row[:2] for row in rows(result)] == [["policies", "not_valid"]]
    assert result.stderr.splitlines() == ["looked at 1 folder and 1 policy: 1 finding"]


def test_in_a_structured_log_format_what_tfpolicy_says_is_a_record(config_file, tmp_path):
    folder = write_policies(tmp_path, {"p/a.policy.hcl": policy(condition=f"{NONSENSE} == 1")})
    args = ["--log-format", "json", "--log-level", "info", "terraform", "policy", "validate"]
    result = run(config_file, None, [*args, str(folder / "p")], tools=FakeTools("tfpolicy"))
    assert result.exit_code == 3, result.output
    records = [json.loads(line) for line in result.stderr.splitlines()]
    assert [(record["level"], record["message"]) for record in records] == [
        ("warning", "Failure!\nError: a.policy.hcl is not valid"),
        ("info", "looked at 1 folder and 1 policy: 1 finding"),
    ]


def test_a_file_that_cannot_be_read_is_a_finding_and_the_rest_are_checked(ldo):
    change(TEST_FILE, policytest(GOOD, BAD))
    change("policies/open.policy.hcl", 'x = 1\ny = "\n')
    change("policies/z.policy.hcl", policy("Wrong"))
    result = ldo("lint", "-o", "json")
    assert result.exit_code == 3, result.output
    assert [
        (finding["file"], finding["line"], finding["rule"]) for finding in json.loads(result.stdout)
    ] == [
        (at("policies/open.policy.hcl"), 2, "file_unreadable"),
        (at("policies/z.policy.hcl"), 1, "name_not_snake_case"),
    ]
    assert json.loads(result.stdout)[0]["message"] == "a string is not closed"
    left = ldo("lint", "--exclude", "file_unreadable", "--exclude", "name_not_snake_case")
    assert left.exit_code == 0, left.output


@pytest.mark.parametrize("command", ["test", "check"])
def test_policies_without_tests_only_warn_when_they_may(ldo, command):
    change("policies/deep/more.policy.hcl", policy())
    refused = ldo(command, "-o", "csv")
    assert refused.exit_code == 3, refused.output
    assert [row[:2] for row in rows(refused)] == [[at("policies/deep"), "no_tests"]]
    allowed = ldo(command, "--allow-untested", "-o", "json")
    assert allowed.exit_code == 0, allowed.output
    assert json.loads(allowed.stdout) == []
    warning, note = allowed.stderr.splitlines()
    assert warning.startswith(f"warning: {at('policies/deep')}: there are no tests for these")
    assert note == "looked at 2 folders, 2 policies and 1 test file: no findings"


def test_a_gap_only_warns_when_it_may_but_a_failing_test_does_not(ldo):
    change(TEST_FILE, policytest(GOOD))
    gap = ldo("test", "--allow-untested")
    assert gap.exit_code == 0, gap.output
    assert f"warning: {at(POLICY_FILE, 5)}: no test depends on the condition" in gap.stderr
    change(TEST_FILE, policytest(GOOD.replace('"5.2.0"', "null")))
    failing = ldo("test", "--allow-untested", "-o", "csv")
    assert failing.exit_code == 3, failing.output
    assert [row[:2] for row in rows(failing)] == [["policies", "tests_fail"]]
    said = failing.stderr.splitlines()  # what came of the tests, then what is wrong
    assert said[-3:-1] == [
        " # modules.policytest.hcl... fail",
        "Error: versioned is not as expected",
    ]


@pytest.mark.skipif(sys.platform == "win32", reason="making links needs privileges on Windows")
def test_a_linked_folder_is_not_followed_and_the_lint_says_so(ldo):
    change("shared/broken.policy.hcl", "{")
    Path("policies/common").symlink_to("../shared")
    warning = f"warning: {at('policies/common')} is a link, which is not followed, so nothing in it"
    for command in ("lint", "check", "validate", "test", "fmt"):
        result = ldo(command)
        assert result.exit_code == 0, result.output
        assert (warning in result.stderr) == (command in {"lint", "check"})


def test_a_folder_of_policies_and_one_of_tests_can_be_named(ldo):
    change("elsewhere/a.policy.hcl", policy())
    change("checks/a.policytest.hcl", policytest(GOOD, BAD, targets='"a.policy.hcl"'))
    tools = FakeTools("terraform", "tfpolicy")
    result = ldo("check", "elsewhere", "--tests", "checks", "--stage", "setup", tools=tools)
    assert result.exit_code == 0, result.output
    judged = [call[2:] for call in tools.calls if "tfpolicy" in call[0]]
    assert judged[0] == ["--policies=elsewhere", "--evaluation-stage=setup"]
    assert judged[1] == ["--policies=elsewhere", "--tests=checks", "--evaluation-stage=setup"]


def test_inputs_go_to_the_tests_and_to_nothing_else(ldo):
    change("in.tfvars", "size = 1\n")
    tools = FakeTools("terraform", "tfpolicy")
    options = ["--input", "a=1", "--input", "b=x=y", "--input-file", "in.tfvars"]
    assert ldo("check", *options, tools=tools).exit_code == 0
    given = ["--input=a=1", "--input=b=x=y", "--input-file=in.tfvars"]
    for call in tools.calls:
        assert (call[-3:] == given) == (call[1] == "test")


def test_fmt_writes_the_files_and_says_which_changed(ldo):
    change(POLICY_FILE, UNTIDY)
    check = ldo("fmt", "--check", "-o", "csv")
    assert check.exit_code == 3, check.output
    assert rows(check) == [[at(POLICY_FILE), "not formatted"], [at(TEST_FILE), "formatted"]]
    assert check.stderr.splitlines() == ["1 of 2 not formatted: run without --check"]
    assert Path(POLICY_FILE).read_text("utf-8") == UNTIDY
    changed = ldo("fmt", "-o", "json")
    assert changed.exit_code == 0, changed.output
    assert json.loads(changed.stdout) == [
        {"file": at(POLICY_FILE), "state": "changed"},
        {"file": at(TEST_FILE), "state": "formatted"},
    ]
    assert changed.stderr.splitlines() == ["changed 1 of 2; the rest were formatted"]
    assert Path(POLICY_FILE).read_text("utf-8") == policy()
    again = ldo("fmt", "--check", tools=FakeTools("tofu"))
    assert again.exit_code == 0, again.output
    assert again.stderr.splitlines() == ["0 of 2 not formatted"]


def test_fmt_stops_at_a_file_terraform_cannot_read(ldo):
    change(POLICY_FILE, UNTIDY)
    change("policies/z.policy.hcl", f"x {REFUSED} 1\n")
    for options in ((), ("--check",)):
        result = ldo("fmt", *options)
        assert result.exit_code == 1
        assert isinstance(result.exception, CommandError)
        assert "terraform fmt cannot read every file" in str(result.exception)
        assert at("policies/z.policy.hcl") in str(result.exception)
    assert Path(POLICY_FILE).read_text("utf-8") == UNTIDY


@pytest.mark.parametrize(
    ("command", "present", "message", "hint"),
    [
        ("check", ["terraform"], "tfpolicy is not on PATH", TFPOLICY_HINT),
        ("check", ["tfpolicy"], "neither terraform nor tofu is on PATH", TERRAFORM_HINT),
        ("validate", ["terraform"], "tfpolicy is not on PATH", TFPOLICY_HINT),
        ("test", ["terraform"], "tfpolicy is not on PATH", TFPOLICY_HINT),
        ("fmt", ["tfpolicy"], "neither terraform nor tofu is on PATH", TERRAFORM_HINT),
    ],
)
def test_a_missing_tool_is_one_error_before_anything_runs(ldo, command, present, message, hint):
    tools = FakeTools(*present)
    result = ldo(command, tools=tools)
    assert result.exit_code == 1
    assert isinstance(result.exception, CommandError)
    assert (str(result.exception), result.exception.hint) == (message, hint)
    assert tools.calls == []


def test_lint_needs_no_tool(ldo):
    tools = FakeTools()
    assert ldo("lint", tools=tools).exit_code == 0
    assert tools.calls == []


def test_a_tool_that_cannot_be_run_is_an_error(ldo):
    tools = FakeTools("terraform", "tfpolicy")

    def refuse(cmd, **_):
        raise PermissionError(13, "Permission denied")

    tools.run = refuse
    for command in ("check", "validate", "test", "fmt"):
        result = ldo(command, tools=tools)
        assert result.exit_code == 1
        assert isinstance(result.exception, CommandError)
        tool = "tfpolicy" if command in {"validate", "test"} else "terraform"
        assert str(result.exception) == f"{tool} could not be run: Permission denied"


@pytest.fixture
def told_to_stop(tmp_path, monkeypatch):
    """Tools that a signal to stop comes to as soon as they work on a copy, and the folder the
    copies are made in."""
    folder = tmp_path / "temporary"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    tools = FakeTools("terraform", "tfpolicy")
    judge = tools.run

    def run_tool(cmd, **options):
        if any(str(folder) in word for word in cmd):
            assert list(folder.iterdir())
            signal.raise_signal(signal.SIGTERM)
        return judge(cmd, **options)

    tools.run = run_tool
    before = signal.signal(signal.SIGTERM, signal.SIG_DFL)
    yield tools, folder
    signal.signal(signal.SIGTERM, before)


@pytest.mark.parametrize("command", ["check", "test", "fmt"])
def test_a_command_that_is_told_to_stop_removes_its_copies_first(ldo, told_to_stop, command):
    tools, folder = told_to_stop
    result = ldo(command, tools=tools)
    assert result.exit_code == 128 + signal.SIGTERM
    assert list(folder.iterdir()) == []


@pytest.mark.parametrize("command", ["check", "lint", "validate", "test", "fmt"])
def test_nothing_to_check_is_an_error(ldo, command):
    for folder, message in (("nowhere", "no such folder: nowhere"), ("tests", "No policies")):
        result = ldo(command, folder)
        assert result.exit_code == 1
        assert isinstance(result.exception, InputError)
        assert message in str(result.exception)
        assert result.exception.hint


@pytest.mark.parametrize("command", ["check", "lint", "test", "fmt"])
def test_a_folder_of_tests_that_is_not_there_is_an_error(ldo, command):
    result = ldo(command, "--tests", "nowhere")
    assert result.exit_code == 1
    assert str(result.exception) == "no such folder: nowhere"


@pytest.mark.parametrize("command", ["check", "test"])
def test_an_input_file_that_is_not_there_is_an_error(ldo, command):
    tools = FakeTools("terraform", "tfpolicy")
    result = ldo(command, "--input-file", "none.tfvars", tools=tools)
    assert result.exit_code == 1
    assert str(result.exception) == "no such file: none.tfvars"
    assert tools.calls == []


@pytest.mark.parametrize(
    ("args", "words"),
    [
        (["check", "--stage", "apply"], "'apply' is not one of 'plan', 'setup'"),
        (["validate", "--stage", "PLAN"], "'PLAN' is not one of 'plan', 'setup'"),
        (["lint", "--exclude", "nope"], "Unknown rule: nope. The rules are enforce_missing"),
        (["check", "--exclude", "nope"], "Invalid value for '--exclude'"),
        (["test", "--input", "name"], "give NAME=VALUE, not 'name'"),
        (["check", "--input", "=1"], "give NAME=VALUE, not '=1'"),
        (["validate", "--tests", "tests"], "No such option: --tests"),
        (["lint", "--stage", "plan"], "No such option: --stage"),
        (["fmt", "--exclude", "enforce_missing"], "No such option: --exclude"),
        (["test", "--check"], "No such option: --check"),
        (["check", "-o", "xml"], "'xml' is not one of"),
    ],
)
def test_a_bad_option_or_value_is_a_usage_error(ldo, args, words):
    result = ldo(*args)
    assert result.exit_code == 2
    assert words in usage_error(result)


def test_lints_help_names_every_rule(ldo):
    text = usage_error(ldo("lint", "--help"))
    for rule, asks in RULES.items():
        assert f"{rule}: {asks}" in text


def cut_off():
    """Tools whose tfpolicy loses the provider registry in the copies of the folder cut_off,
    once it has judged the tests there as they are."""
    change("policies/cut_off/modules.policy.hcl", policy())
    change("tests/cut_off/modules.policytest.hcl", policytest(GOOD, BAD))
    tools = FakeTools("terraform", "tfpolicy")
    judge, copies = tools.run, []

    def run_tool(cmd, **options):
        if cmd[1] == "test" and "ldo-tfpolicy-" in cmd[2] and cmd[2].endswith("cut_off"):
            copies.append(cmd)
            if len(copies) > 1:
                return subprocess.CompletedProcess(cmd, 1, "Failure!\n", "Error: no answer\n")
        return judge(cmd, **options)

    tools.run = run_tool
    return tools


@pytest.mark.parametrize("command", ["test", "check"])
def test_a_folder_whose_proof_goes_wrong_is_an_error_and_the_rest_is_checked(ldo, command):
    result = ldo(command, "-o", "json", tools=cut_off())
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout) == []
    note, error, said, hint = result.stderr.splitlines()
    assert note == "looked at 2 folders, 2 policies and 2 test files: no findings"
    assert error == (
        f"error: {at('policies/cut_off')}: tfpolicy could not run the tests in a copy, so what "
        "they prove cannot be checked: Failure!"
    )
    assert said == "Error: no answer"
    assert hint.startswith("hint: ")
    # Anything found in the other folder is there too, and is what the exit code says.
    change(TEST_FILE, policytest(GOOD))
    found = ldo(command, "-o", "csv", tools=cut_off())
    assert found.exit_code == 3, found.output
    assert [row[:2] for row in rows(found)] == [[at(POLICY_FILE, 5), "condition_can_be_true"]]
    assert error in found.stderr
    # That a test is missing may be let through, but not that nobody could look.
    allowed = ldo(command, "--allow-untested", tools=cut_off())
    assert allowed.exit_code == 1, allowed.output
    assert error in allowed.stderr


def test_a_page_says_what_could_not_be_checked(ldo):
    result = ldo("test", "-o", "html", tools=cut_off())
    assert result.exit_code == 1, result.output
    assert '<p class="note">looked at 2 folders' in result.stdout
    assert f'<p class="error">{at("policies/cut_off")}: tfpolicy could not run' in result.stdout
