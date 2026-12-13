import json

import pytest

from fakes.policy import NOW, PUBLIC_BLOBS, catalogue, rule, storage
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import testing

DEFINITION = {
    "properties": {
        "mode": "All",
        "parameters": {
            "effect": {
                "type": "String",
                "allowedValues": ["Audit", "Deny"],
                "defaultValue": "Audit",
            }
        },
        "policyRule": rule({"field": PUBLIC_BLOBS, "equals": True}, "[parameters('effect')]"),
    }
}
TESTS = """\
parameters:
  effect: Deny
cases:
  - name: Public blobs
    resource: RESOURCE_OPEN
    expect: Deny
  - name: Private blobs
    resource: RESOURCE_CLOSED
    expect: compliant
  - name: Audited, when asked
    resource: RESOURCE_OPEN
    parameters: {effect: Audit}
    expect: audit
"""


def layout(tmp_path, tests=TESTS, name="no-public-blobs"):
    definitions = tmp_path / "definitions" / "storage"
    definitions.mkdir(parents=True)
    (definitions / f"{name}.json").write_text(json.dumps(DEFINITION), "utf-8")
    folder = tmp_path / "tests" / "storage"
    folder.mkdir(parents=True)
    text = tests.replace("RESOURCE_OPEN", json.dumps(storage(allowBlobPublicAccess=True)))
    text = text.replace("RESOURCE_CLOSED", json.dumps(storage(allowBlobPublicAccess=False)))
    (folder / "no-public-blobs.yaml").write_text(text, "utf-8")
    return tmp_path / "definitions", tmp_path / "tests"


def results(tmp_path, tests=TESTS, *, only=None, name="no-public-blobs"):
    definitions, folder = layout(tmp_path, tests, name)
    suite = testing.load(testing.find_definitions([definitions]), folder)
    return list(testing.run(suite, catalogue(), now=NOW, only=only))


def test_every_case_passes_with_its_expected_outcome(tmp_path):
    found = results(tmp_path)
    assert [(item.case, item.outcome, item.passed) for item in found] == [
        ("Public blobs", "Deny", True),
        ("Private blobs", "compliant", True),
        ("Audited, when asked", "Audit", True),
    ]
    assert found[0].where.endswith("no-public-blobs.yaml:4:5")


def test_only_runs_the_case_named(tmp_path):
    assert [item.case for item in results(tmp_path, only="private BLOBS")] == ["Private blobs"]


def test_a_case_that_finds_another_outcome_fails_with_the_reason(tmp_path):
    found = results(tmp_path, TESTS.replace("expect: compliant", "expect: Deny"))
    assert not found[1].passed
    assert found[1].detail == "the if is false, so the resource is compliant"
    assert found[1].result is not None


def test_a_case_that_cannot_be_evaluated_fails_with_the_error(tmp_path):
    found = results(
        tmp_path, TESTS.replace("parameters: {effect: Audit}", "parameters: {effect: Disabled}")
    )
    assert (found[2].outcome, found[2].passed) == ("error", False)
    assert "is not an allowed value of effect" in found[2].detail


@pytest.mark.parametrize(
    ("tests", "problem"),
    [
        ("cases: [\n", "no-public-blobs.yaml"),
        ("- a\n", "a test file is a map with a list of cases"),
        ("cases: []\nextra: 1\n", "'extra' is not a key of a test file"),
        ("parameters: [1]\ncases: []\n", "parameters is a map of names and values"),
        ("cases: []\n", "the file has no cases"),
        ("cases: [1]\n", "a case is a map"),
        (
            "cases:\n  - {name: a, expect: Deny, oops: 1, resource: {}}\n",
            "'oops' is not a key of a case",
        ),
        ("cases:\n  - {name: a}\n", "the case has no resource"),
        ("cases:\n  - {name: a, resource: {}, expect: maybe}\n", "expect is an effect, compliant"),
        ("cases:\n  - {name: a, resource: {}, expect: Deny, related: {}}\n", "related is a list"),
        (
            "cases:\n  - {name: a, resource: RESOURCE_OPEN, expect: Deny}\n"
            "  - {name: A, resource: RESOURCE_OPEN, expect: Deny}\n",
            "another case is named 'A'",
        ),
    ],
)
def test_problems_in_a_test_file_fail_with_their_place(tmp_path, tests, problem):
    found = [item for item in results(tmp_path, tests) if not item.passed]
    assert any(problem in item.detail for item in found), [item.detail for item in found]


def test_a_definition_without_tests_or_unreadable_fails(tmp_path):
    found = results(tmp_path, name="other")
    assert next(item.detail for item in found).startswith("no test file named other.yaml")
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "bad.json").write_text("{", "utf-8")
    suite = testing.load([broken / "bad.json"], tmp_path / "tests")
    assert suite[0].name == "bad"
    assert "bad.json" in suite[0].problems[0]


def test_a_resource_without_a_type_is_an_error_row(tmp_path):
    found = results(tmp_path, "cases:\n  - {name: a, resource: {name: x}, expect: Deny}\n")
    assert found[0].outcome == "error"
    assert "has no type" in found[0].detail


def test_finding_files(tmp_path):
    definitions, folder = layout(tmp_path)
    assert [path.name for path in testing.find_definitions([definitions])] == [
        "no-public-blobs.json"
    ]
    single = definitions / "storage" / "no-public-blobs.json"
    assert testing.find_definitions([single]) == [single]
    with pytest.raises(InputError, match="is neither a file nor a folder"):
        testing.find_definitions([tmp_path / "missing"])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(InputError, match="no definition files"):
        testing.find_definitions([empty])
    with pytest.raises(InputError, match="is not a folder of test files"):
        testing.find_tests(tmp_path / "missing")
    (folder / "other").mkdir()
    (folder / "other" / "No-Public-Blobs.yml").write_text("cases: []\n", "utf-8")
    with pytest.raises(InputError, match="have one name"):
        testing.find_tests(folder)
