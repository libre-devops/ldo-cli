from pathlib import Path

import pytest

from fakes.terraform import FakeTools
from libre_devops_helpers.core.errors import CommandError
from libre_devops_helpers.core.process import CommandRunner
from libre_devops_helpers.terraform.tools import (
    TERRAFORM_DOCS_HINT,
    TERRAFORM_HINT,
    TFPOLICY_HINT,
    format_code,
    formatter,
    require_formatter,
    terraform_docs,
    tfpolicy,
)


def test_terraform_formats_and_tofu_stands_in_when_it_is_missing():
    both = FakeTools("terraform", "tofu")
    assert formatter(which=both.find, runner=both.run).name == "terraform"
    tofu = FakeTools("tofu")
    tool = formatter(which=tofu.find, runner=tofu.run)
    assert tool.name == "tofu"
    tofu.formatted = ["variables.tf"]
    assert format_code(tool, [Path("a"), Path("b.tf")], recursive=False) == [
        "variables.tf",
        "variables.tf",
    ]
    assert format_code(tool, [Path("a")], recursive=True) == ["variables.tf"]
    assert [call[1:] for call in tofu.calls] == [
        ["fmt", "a"],
        ["fmt", "b.tf"],
        ["fmt", "-recursive", "a"],
    ]
    assert formatter(which=FakeTools().find) is None


def test_terraform_docs_must_be_on_path():
    tools = FakeTools("terraform-docs")
    assert terraform_docs(which=tools.find, runner=tools.run).name == "terraform-docs"
    with pytest.raises(CommandError) as missing:
        terraform_docs(which=FakeTools().find)
    assert missing.value.hint == TERRAFORM_DOCS_HINT


def test_a_formatter_can_be_needed():
    tofu = FakeTools("tofu")
    assert require_formatter(which=tofu.find, runner=tofu.run).name == "tofu"
    with pytest.raises(CommandError, match="neither terraform nor tofu is on PATH") as missing:
        require_formatter(which=FakeTools().find)
    assert missing.value.hint == TERRAFORM_HINT


def test_tfpolicy_must_be_on_path_and_is_given_time_to_fetch_a_provider():
    tools = FakeTools("tfpolicy")
    tool = tfpolicy(which=tools.find, runner=tools.run)
    assert (tool.name, tool.executable) == ("tfpolicy", "/usr/bin/tfpolicy")
    assert tool.timeout_seconds > CommandRunner.timeout_seconds
    with pytest.raises(CommandError, match="tfpolicy is not on PATH") as missing:
        tfpolicy(which=FakeTools().find)
    assert missing.value.hint == TFPOLICY_HINT
    assert TFPOLICY_HINT == (
        "install tfpolicy: https://developer.hashicorp.com/terraform/policy/install"
    )
