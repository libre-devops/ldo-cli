"""Whether a test would notice each policy going wrong, with a tfpolicy that judges mocks as
the real one does."""

import os
import sys
import tempfile
from pathlib import Path

import pytest

from fakes.terraform import FakeTools
from fakes.tfpolicy import BAD, GOOD, mock, policy, policytest, write_policies
from libre_devops_helpers.core.errors import CommandError, InputError
from libre_devops_helpers.core.process import Outcome
from libre_devops_helpers.terraform.policy import scratch
from libre_devops_helpers.terraform.policy.files import find
from libre_devops_helpers.terraform.policy.proof import prove
from libre_devops_helpers.terraform.tools import tfpolicy

TEST_FILE = "tests/modules.policytest.hcl"
POLICY_FILE = "policies/modules.policy.hcl"
# A mock that proves nothing: no policy looks at its module, and tfpolicy passes it.
UNRELATED = mock("other", module="example.test/other", version="null")
# A module the filter below leaves out, which would fail without it.
OLD = 'meta.version != "0.0.0"'
LEFT_OUT = mock("left_out", version='"0.0.0"')
# What the messages of the policies are in a copy.
SAYS_NOTHING = '"-"'


@pytest.fixture(autouse=True)
def copies(tmp_path, monkeypatch):
    """The temporary folder the copies go in, which has to be empty at the end."""
    folder = tmp_path / "temporary"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    yield folder
    assert list(folder.iterdir()) == []


class Judge:
    """Runs the fake tfpolicy, and keeps the policies it was run on."""

    def __init__(self):
        tools = FakeTools("tfpolicy")
        self.tool = tfpolicy(which=tools.find, runner=tools.run)
        self.texts = []

    def __call__(self, policies, tests):
        (file,) = policies.glob("modules.policy.hcl")
        self.texts.append(file.read_bytes().decode("utf-8"))
        return self.tool.attempt("test", f"--policies={policies}", f"--tests={tests}")


def write(folder, text, *mocks):
    return write_policies(folder, {POLICY_FILE: text, TEST_FILE: policytest(*mocks)})


def proved(folder, run=None):
    (only,) = find(folder / "policies").folders
    return prove(only, run or Judge())


def places(findings):
    return [(finding.path.name, finding.line, finding.rule) for finding in findings]


def test_tests_that_prove_a_policy_leave_nothing_and_change_nothing(tmp_path):
    folder = write_policies(tmp_path / "module")
    judge = Judge()
    assert proved(folder, judge) == []
    assert (folder / POLICY_FILE).read_text("utf-8") == policy()
    # Once untouched, then with the condition fixed to each value.
    assert judge.texts[0] == policy(message=SAYS_NOTHING)
    assert sorted(judge.texts[1:]) == [
        policy(condition="false", message=SAYS_NOTHING),
        policy(condition="true", message=SAYS_NOTHING),
    ]


@pytest.mark.parametrize(
    ("text", "mocks", "found"),
    [
        pytest.param(policy(), [GOOD], [(5, "condition_can_be_true")], id="no test fails"),
        pytest.param(policy(), [BAD], [(5, "condition_can_be_false")], id="no test passes"),
        pytest.param(
            policy(),
            [UNRELATED],
            [(5, "condition_can_be_true"), (5, "condition_can_be_false")],
            id="no test of it at all",
        ),
        pytest.param(
            policy(filter=OLD), [GOOD, BAD], [(3, "filter_can_be_true")], id="the filter untested"
        ),
        pytest.param(
            policy(condition='meta.version == "5.2.0"', filter=OLD),
            [GOOD, BAD, LEFT_OUT],
            [],
            id="the filter tested",
        ),
        pytest.param(policy(enforce=False), [GOOD], [(1, "enforces_nothing")], id="no condition"),
        pytest.param(
            policy("first") + policy("second", 'meta.version != "0.0.0"'),
            [GOOD, BAD],
            [(13, "condition_can_be_true")],
            id="a failure that is another policy's",
        ),
    ],
)
def test_what_no_test_depends_on(tmp_path, text, mocks, found):
    folder = write(tmp_path, text, *mocks)
    findings = proved(folder)
    assert places(findings) == [("modules.policy.hcl", *place) for place in found]
    assert {finding.check for finding in findings} <= {"test"}
    assert all(finding.path == folder / POLICY_FILE for finding in findings)


TRUE, FALSE = {"condition": "true"}, {"condition": "false"}


@pytest.mark.parametrize(
    ("written", "mocks", "found", "tried"),
    [
        # It can never fail, which no test has to be run to find.
        (TRUE, [GOOD], ["condition_can_be_true"], [FALSE]),
        ({"condition": "( (true) )"}, [GOOD], ["condition_can_be_true"], [FALSE]),
        (
            {"condition": "true # until March"},
            [GOOD],
            ["condition_can_be_true"],
            [{"condition": "false # until March"}],
        ),
        # A ban, with a test that shows it, then without one.
        (FALSE, [BAD], [], [TRUE]),
        ({"condition": "(false)"}, [BAD], [], [TRUE]),
        (FALSE, [UNRELATED], ["condition_can_be_true"], [TRUE]),
        ({"condition": "(/* never */ false)"}, [UNRELATED], ["condition_can_be_true"], [TRUE]),
        # It leaves nothing out, as a policy without a filter does.
        ({"filter": "true"}, [GOOD, BAD], [], [TRUE, FALSE]),
        ({"filter": "(/* all */ true)"}, [GOOD, BAD], [], [TRUE, FALSE]),
        # It leaves everything out, which a test of what the policy judges would show.
        (
            {"filter": "false"},
            [GOOD],
            ["filter_can_be_true", "condition_can_be_true", "condition_can_be_false"],
            [{"filter": "true"}, TRUE, FALSE],
        ),
    ],
)
def test_an_expression_that_is_written_as_a_plain_value(tmp_path, written, mocks, found, tried):
    judge = Judge()
    findings = proved(write(tmp_path, policy(**written), *mocks), judge)
    assert [finding.rule for finding in findings] == found
    changed = [policy(**written | change, message=SAYS_NOTHING) for change in tried]
    assert sorted(judge.texts[1:]) == sorted(changed)


@pytest.mark.parametrize(
    ("text", "words"),
    [
        (policy(), "no test depends on the condition of 'pinned' failing. Add one with "),
        (policy(condition="true"), "the condition of 'pinned' is always true, so it can never "),
        (policy(filter=OLD), "no test depends on the filter of 'pinned'. Add one it leaves out "),
        (policy(enforce=False), "'pinned' enforces nothing, so there is nothing to prove. Give"),
    ],
)
def test_a_finding_names_the_policy_and_says_what_to_do(tmp_path, text, words):
    messages = [finding.message for finding in proved(write(tmp_path, text, GOOD))]
    assert any(message.startswith(words) for message in messages), messages
    assert all(message.count(". ") == 1 and message.endswith(".") for message in messages)


def test_two_policies_that_always_fail_together_are_told_apart_by_files_of_their_own(tmp_path):
    folder = write(tmp_path, policy("first") + policy("second"), GOOD, BAD)
    first, second = proved(folder)
    assert (first.rule, first.line, second.line) == ("condition_can_be_true", 5, 13)
    assert first.message.endswith(
        "or give the policy a file and tests of its own if another always fails with it."
    )


def test_findings_are_in_the_order_of_the_files_and_their_text(tmp_path):
    many = "".join(policy(f"p{number}", filter=OLD) for number in range(12))
    folder = write_policies(
        tmp_path,
        {
            POLICY_FILE: many,
            "policies/a.policy.hcl": policy(enforce=False),
            TEST_FILE: policytest(UNRELATED),
        },
    )
    found = places(proved(folder))
    assert found[0] == ("a.policy.hcl", 1, "enforces_nothing")
    rules = ["filter_can_be_true", "condition_can_be_true", "condition_can_be_false"]
    assert found[1:] == [
        ("modules.policy.hcl", 9 * number + line, rule)
        for number in range(12)
        for line, rule in zip((3, 6, 6), rules, strict=True)
    ]


def test_a_filter_written_after_the_condition_is_found_after_it(tmp_path):
    text = policy().removesuffix("}\n") + f"  filter = {OLD}\n}}\n"
    found = places(proved(write(tmp_path, text, UNRELATED)))
    assert [rule for _name, _line, rule in found] == [
        "condition_can_be_true",
        "condition_can_be_false",
        "filter_can_be_true",
    ]


def test_a_message_that_reads_what_a_mock_leaves_out_does_not_hide_a_gap(tmp_path):
    # Fixed to false, the second policy fails the mock too, and its message has no owner to
    # name: an error, which would pass for a test that saw the policy fail.
    second = policy("second", 'meta.version != "0.0.0"', message='"Ask ${meta.owner}."')
    folder = write(tmp_path, policy("first") + second, BAD)
    assert (13, "condition_can_be_false") in [place[1:] for place in places(proved(folder))]


def test_the_messages_of_a_copy_say_nothing_and_every_line_stays_where_it_was(tmp_path):
    text = """\
module_policy "example.test/storage" "pinned" {
  enforce {
    condition     = meta.version != null
    error_message = join(" ", [ # why
      "Give the module",
      meta.version,
    ]) # who
    info_message  = <<-EOT
      Pinned.
    EOT
  }

  locals {
    error_message = "kept"
  }
}
"""
    judge = Judge()
    proved(write(tmp_path, text.replace("\n", "\r\n"), GOOD, BAD), judge)
    assert judge.texts[0].splitlines() == [
        'module_policy "example.test/storage" "pinned" {',
        "  enforce {",
        "    condition     = meta.version != null",
        '    error_message = "-"',
        "",
        "",
        " # who",
        '    info_message  = "-"',
        "",
        "",
        "  }",
        *text.splitlines()[11:],
    ]


def test_the_copy_holds_what_tfpolicy_reads_as_far_apart_as_before(tmp_path):
    plugins = """\
policy {
  plugins {
    beside  = { source = "../bin/tool" }
    missing = { source = "../bin/none" }
    apart   = { "source" : "registry.example.test/a/b" }
    unnamed = {}
  }
}
"""
    root = tmp_path / "module"
    folder = write_policies(
        root,
        {
            POLICY_FILE: plugins + policy(),
            "policies/more.policy.json": "{}",
            "policies/README.md": "",
            TEST_FILE: 'policytest {\n  plugins {\n    own = { source = "./own.sh" }\n  }\n}\n'
            + policytest(GOOD, BAD),
            "tests/own.sh": "#!/bin/sh\n",
            "bin/tool": "#!/bin/sh\n",
            "bin/other": "",
        },
    )
    (root / "bin" / "tool").chmod(0o555)
    seen = []

    def run(policies, tests):
        top = Path(os.path.commonpath([policies, tests]))
        seen.append([path.relative_to(top).as_posix() for path in top.rglob("*") if path.is_file()])
        assert os.access(top / "bin" / "tool", os.X_OK)
        # The whole path is there again, under the scratch folder.
        assert top.as_posix().endswith(root.relative_to(root.anchor).as_posix())
        return Judge()(policies, tests)

    assert proved(folder, run) == []
    assert [sorted(files) for files in seen] == [
        [
            "bin/tool",
            "policies/modules.policy.hcl",
            "policies/more.policy.json",
            "tests/modules.policytest.hcl",
            "tests/own.sh",
        ]
    ] * 3


def test_a_policy_kept_read_only_is_changed_in_the_copy(tmp_path):
    folder = write(tmp_path, policy(), GOOD)
    (folder / POLICY_FILE).chmod(0o444)
    assert places(proved(folder)) == [("modules.policy.hcl", 5, "condition_can_be_true")]


@pytest.mark.skipif(sys.platform == "win32", reason="making links needs privileges on Windows")
def test_a_linked_folder_is_copied_to_where_the_link_is(tmp_path):
    folder = write(tmp_path / "shared", policy(), GOOD)
    (tmp_path / "module").mkdir()
    for name in ("policies", "tests"):
        (tmp_path / "module" / name).symlink_to(folder / name)
    judge = Judge()
    findings = proved(tmp_path / "module", judge)
    linked = tmp_path / "module" / "policies" / "modules.policy.hcl"
    assert [(finding.path, finding.rule) for finding in findings] == [
        (linked, "condition_can_be_true")
    ]
    assert len(judge.texts) == 3


def test_plugins_left_running_from_a_copy_are_stopped_and_nothing_is_looked_for_without_one(
    tmp_path, monkeypatch, copies
):
    stopped = []
    monkeypatch.setattr(scratch, "_stop_programs", stopped.append)
    folder = write(tmp_path, policy(), GOOD, BAD)
    assert proved(folder) == []
    assert stopped == []
    names = []

    def run(policies, tests):
        names.append(policies.relative_to(copies).parts[0])
        return Judge()(policies, tests)

    plugins = 'policy {\n  plugins {\n    own = { source = "./own" }\n  }\n}\n'
    write_policies(folder, {POLICY_FILE: plugins + policy(), "policies/own": ""})
    assert proved(folder, run) == []
    assert sorted(stopped) == sorted(names)
    assert len(set(names)) == 3


def test_tests_that_fail_in_the_copy_prove_nothing(tmp_path):
    folder = write_policies(tmp_path)
    with pytest.raises(CommandError, match="pass where they are but not in a copy") as raised:
        proved(
            folder, lambda policies, tests: Outcome(1, "a... fail", "Error: no\n  settings.json")
        )
    assert str(raised.value).endswith(
        ", so what they prove cannot be checked: a... fail\nError: no\n  settings.json"
    )
    assert raised.value.hint


@pytest.mark.parametrize(
    "changed",
    [
        Outcome(1, "Failure!", "Error: the registry did not answer"),
        # A word in what is said of an error is not a result.
        Outcome(1, "Reading... done", "Error: it said modules... fail"),
        Outcome(127, ""),
    ],
)
@pytest.mark.parametrize("judged", ["modules... pass", "   # module.example...\npass\n"])
def test_a_run_that_judged_nothing_is_not_a_test_that_noticed(tmp_path, changed, judged):
    folder = write_policies(tmp_path)
    runs = iter([Outcome(0, judged), changed, changed])
    with pytest.raises(CommandError) as raised:
        proved(folder, lambda policies, tests: next(runs))
    assert str(raised.value) == (
        "tfpolicy could not run the tests in a copy, so what they prove cannot be checked: "
        + changed.text
    )
    assert raised.value.hint


def test_results_are_only_looked_for_when_tfpolicy_lists_them(tmp_path):
    folder = write_policies(tmp_path)
    runs = iter([Outcome(0, "all good"), Outcome(1, "not good"), Outcome(1, "not good")])
    assert proved(folder, lambda policies, tests: next(runs)) == []


def test_a_policy_file_that_cannot_be_read_is_never_passed_as_proved(tmp_path):
    folder = write(tmp_path, 'x = "\n', GOOD)
    with pytest.raises(InputError, match=r"modules\.policy\.hcl: line 1: a string is not closed"):
        proved(folder, lambda policies, tests: Outcome(0, ""))
