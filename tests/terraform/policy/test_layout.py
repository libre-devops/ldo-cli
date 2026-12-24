"""The layout of terraform fmt, given to files it passes over."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from fakes.process import FakeRunner
from fakes.terraform import REFUSED, FakeTools
from fakes.tfpolicy import policy, policytest, write_policies
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner
from libre_devops_helpers.terraform.policy.files import find
from libre_devops_helpers.terraform.policy.layout import format_files, lay_out, unformatted
from libre_devops_helpers.terraform.tools import require_formatter

POLICY = policy()
# With blanks at the end of a line, which the fake terraform fmt takes away.
UNTIDY = POLICY.replace("{\n", "{  \n", 1)


@pytest.fixture
def folder(tmp_path):
    return write_policies(
        tmp_path / "module",
        {
            "policies/tidy.policy.hcl": POLICY,
            "policies/untidy.policy.hcl": UNTIDY,
            "tests/untidy.policytest.hcl": policytest() + "# end \n",
        },
    )


def tool(*present, tools=None):
    tools = tools or FakeTools(*(present or ("terraform",)))
    return require_formatter(which=tools.find, runner=tools.run)


def names(laid):
    return [item.path.name for item in laid]


def test_every_policy_and_test_is_formatted_and_nothing_else_is_written(folder):
    tidy = (folder / "policies" / "tidy.policy.hcl").stat().st_mtime_ns
    laid = format_files(tool(), find(folder / "policies"), write=True)
    assert names(laid) == ["tidy.policy.hcl", "untidy.policy.hcl", "untidy.policytest.hcl"]
    assert [item.formatted for item in laid] == [True, False, False]
    assert (folder / "policies" / "untidy.policy.hcl").read_text("utf-8") == POLICY
    assert (folder / "tests" / "untidy.policytest.hcl").read_text("utf-8").endswith("# end\n")
    assert (folder / "policies" / "tidy.policy.hcl").stat().st_mtime_ns == tidy
    again = format_files(tool(), find(folder / "policies"), write=True)
    assert all(item.formatted for item in again)


def test_nothing_is_written_when_only_asked_which_would_change(folder):
    laid = format_files(tool(), find(folder / "policies"), write=False)
    assert [item.formatted for item in laid] == [True, False, False]
    assert (folder / "policies" / "untidy.policy.hcl").read_text("utf-8") == UNTIDY


def test_tofu_formats_when_there_is_no_terraform(folder):
    tools = FakeTools("tofu")
    laid = format_files(tool(tools=tools), find(folder / "policies"), write=False)
    assert [item.formatted for item in laid] == [True, False, False]
    ((name, *options, copies),) = tools.calls
    assert (name, options) == ("/usr/bin/tofu", ["fmt", "-list=false", "-recursive"])
    assert not os.path.exists(copies)


@pytest.mark.skipif(sys.platform == "win32", reason="terraform does not go by PWD there")
def test_terraform_starts_in_the_current_folder_and_is_told_where_that_really_is(
    folder, monkeypatch
):
    """A version manager looks in the current folder for the version to run, or in the one that
    -chdir names; and terraform makes its way to the copies from PWD."""
    link = folder.parent / "link"
    link.symlink_to(folder)
    monkeypatch.chdir(link)
    monkeypatch.setenv("PWD", str(link))
    fake = FakeRunner(lambda args: (0, "", ""))
    terraform = CommandRunner("terraform", "/usr/bin/terraform", runner=fake)
    assert unformatted(terraform, find(Path("policies"))).findings == ()
    ((command, *_options),) = fake.calls
    (given,) = fake.kwargs
    assert command == "fmt"
    assert given["env"]["PWD"] == os.path.realpath(folder)
    assert "cwd" not in given


def test_a_file_keeps_its_mark_its_line_ends_and_its_link(folder):
    crlf = b"\xef\xbb\xbf" + UNTIDY.replace("\n", "\r\n").encode()
    kept = folder / "kept.hcl"
    kept.write_bytes(crlf)
    hidden = folder / "policies" / ".hidden.policy.hcl"
    hidden.write_bytes(crlf)
    try:
        (folder / "policies" / "linked.policy.hcl").symlink_to(kept)
    except OSError:
        pytest.skip("this system does not let anyone make a link")
    format_files(tool(), find(folder / "policies"), write=True)
    wanted = b"\xef\xbb\xbf" + POLICY.replace("\n", "\r\n").encode()
    assert kept.read_bytes() == wanted
    assert (folder / "policies" / "linked.policy.hcl").is_symlink()
    assert hidden.read_bytes() == wanted


def test_when_one_file_cannot_be_read_none_is_changed_and_the_error_says_which(folder):
    write_policies(
        folder,
        {
            "policies/open.policy.hcl": f'x {REFUSED} "\n',
            "policies/refused.policy.hcl": f"x {REFUSED} 1\n",
        },
    )
    with pytest.raises(CommandError) as raised:
        format_files(tool(), find(folder / "policies"), write=True)
    first, *said = str(raised.value).splitlines()
    assert first == "terraform fmt cannot read every file, so none is changed:"
    assert said == [
        f"{folder / 'policies' / 'open.policy.hcl'}: line 1: a string is not closed",
        f"Error: Invalid expression on {folder / 'policies' / 'refused.policy.hcl'}",
    ]
    assert raised.value.hint
    assert (folder / "policies" / "untidy.policy.hcl").read_text("utf-8") == UNTIDY


def test_a_check_finds_each_file_that_would_change_or_cannot_be_read(folder):
    write_policies(
        folder,
        {
            "policies/open.policy.hcl": f'x {REFUSED} "\n',
            "policies/refused.policy.hcl": f"x {REFUSED} 1\n",
        },
    )
    report = unformatted(tool(), find(folder / "policies"))
    # What cannot be read here is a finding of lint's, so it is left to that.
    untidy = (
        "it is not in the layout terraform fmt gives. 'ldo terraform policy fmt' puts it right."
    )
    assert [(finding.path.name, finding.message) for finding in report.findings] == [
        ("refused.policy.hcl", "terraform fmt cannot read it. Put right what it says."),
        ("untidy.policy.hcl", untidy),
        ("untidy.policytest.hcl", untidy),
    ]
    assert {(finding.check, finding.rule, finding.line) for finding in report.findings} == {
        ("fmt", "not_formatted", None)
    }
    refused = folder / "policies" / "refused.policy.hcl"
    assert report.said == (f"Error: Invalid expression on {refused}",)


def test_a_formatter_that_does_not_work_is_an_error_not_a_finding(folder):
    tools = FakeTools("tofu")
    tools.run = lambda cmd, **_: subprocess.CompletedProcess(cmd, 42, "", "no version of tofu\n")
    with pytest.raises(CommandError, match="tofu fmt failed: no version of tofu") as raised:
        unformatted(tool(tools=tools), find(folder / "policies"))
    assert raised.value.hint == "check that tofu works by itself"


def test_files_that_format_one_at_a_time_are_formatted(folder):
    tools = FakeTools("terraform")
    run = tools.run

    def fails_together(cmd, **options):
        if "-recursive" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "stopped\n")
        return run(cmd, **options)

    tools.run = fails_together
    paths = [folder / "policies" / "tidy.policy.hcl", folder / "policies" / "untidy.policy.hcl"]
    assert [item.formatted for item in lay_out(tool(tools=tools), paths)] == [True, False]
