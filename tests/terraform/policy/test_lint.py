"""The shared cases for what the standard asks for, and what they leave to each language."""

from dataclasses import replace
from pathlib import Path

import pytest

from fakes.shared_cases import cases, ids
from fakes.tfpolicy import policy, policytest, write_policies
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.terraform.policy.files import find
from libre_devops_helpers.terraform.policy.lint import RULES, lint, require_rules

LINT = cases("tfpolicy-lint")
FOUND = [case for case in LINT if "error" not in case]
REFUSED = [case for case in LINT if "error" in case]


def of(case, folder, monkeypatch):
    """What ``lint`` finds in a case's files, put in ``folder``, which is made the current
    one so that the paths are as the case gives them."""
    write_policies(folder, case["files"])
    monkeypatch.chdir(folder)
    policies = Path(case["policies"])
    tree = find(policies, Path(case.get("tests", policies)))
    return lint(tree, exclude=case.get("exclude", []))


@pytest.mark.parametrize("case", FOUND, ids=ids(FOUND))
def test_what_the_standard_finds(case, tmp_path, monkeypatch):
    report = of(case, tmp_path, monkeypatch)
    assert [
        {
            "file": finding.path.as_posix(),
            "line": finding.line,
            "rule": finding.rule,
            "message": finding.message,
        }
        for finding in report.findings
    ] == case["findings"]
    assert {finding.check for finding in report.findings} <= {"lint"}
    assert report.said == ()


@pytest.mark.parametrize("case", REFUSED, ids=ids(REFUSED))
def test_what_cannot_be_checked(case, tmp_path, monkeypatch):
    with pytest.raises(InputError) as raised:
        of(case, tmp_path, monkeypatch)
    assert case["error"] in str(raised.value)


def test_every_rule_has_a_case_that_breaks_it():
    broken = {finding["rule"] for case in FOUND for finding in case["findings"]}
    assert broken == set(RULES)


def test_a_rule_there_is_not_is_refused_with_the_names_of_those_there_are(tmp_path):
    write_policies(tmp_path)
    with pytest.raises(InputError) as raised:
        lint(find(tmp_path / "policies"), exclude=["enforce_missing", "no_such", "nor_this"])
    assert str(raised.value).startswith("Unknown rule: no_such, nor_this. The rules are ")
    for rule in RULES:
        assert rule in str(raised.value)
    require_rules(list(RULES))


def test_a_file_that_is_not_text_is_a_finding_with_its_line_and_the_rest_are_read(tmp_path):
    write_policies(tmp_path)
    write_policies(tmp_path, {"policies/z.policy.hcl": policy("Wrong")})
    (tmp_path / "policies" / "latin.policy.hcl").write_bytes(b"# one\n# caf\xe9\n")
    tree = find(tmp_path / "policies")
    assert [(finding.path.name, finding.rule, finding.line) for finding in lint(tree).findings] == [
        ("latin.policy.hcl", "file_unreadable", 2),
        ("z.policy.hcl", "name_not_snake_case", 1),
    ]
    left = lint(tree, exclude=["file_unreadable", "name_not_snake_case"])
    assert left.findings == ()


def test_a_finding_gives_the_place_as_the_path_given_leads_to_it(tmp_path, monkeypatch):
    write_policies(
        tmp_path,
        {"p/a.policy.hcl": policy("Wrong"), "p/b.policies.hcl": "", "p/a.policytest.hcl": ""},
    )
    monkeypatch.chdir(tmp_path)
    places = [finding.place for finding in lint(find(Path("p"))).findings]
    assert places == [
        f"{Path('p/a.policy.hcl')}:1",
        f"{Path('p/a.policytest.hcl')}:1",
        str(Path("p/b.policies.hcl")),
    ]
    assert lint(find(tmp_path / "p")).findings[0].path == tmp_path / "p" / "a.policy.hcl"


def test_each_linked_folder_is_a_warning_and_no_finding(tmp_path):
    links = (Path("policies/common"), Path("tests/common"))
    report = lint(replace(find(write_policies(tmp_path) / "policies"), links=links))
    assert report.findings == ()
    assert report.warnings == tuple(
        f"{link} is a link, which is not followed, so nothing in it is checked." for link in links
    )


def test_a_target_no_file_could_have_is_only_unknown(tmp_path):
    # No system has a folder with a null in its name, and Python refuses to look for one.
    test = policytest(targets='"nul\0/a.policy.hcl"')
    write_policies(tmp_path, {"p/a.policy.hcl": policy(), "p/a.policytest.hcl": test})
    (finding,) = lint(find(tmp_path / "p")).findings
    assert finding.rule == "target_unknown"
