"""Findings: their levels, and the JSON paths that say where in a file each one is."""

import pytest

from libre_devops_helpers.microsoft.copilot import findings
from libre_devops_helpers.microsoft.copilot.findings import FAIL, INFO, WARN, Finding, Report


@pytest.mark.parametrize(
    ("path", "written"),
    [
        ([], "$"),
        (
            ["copilotAgents", "declarativeAgents", 0, "file"],
            "$.copilotAgents.declarativeAgents[0].file",
        ),
        (["@odata.type"], "$['@odata.type']"),
        (["it's"], "$['it\\'s']"),
        (["a\\b"], "$['a\\\\b']"),
        (["allowed-tools"], "$.allowed-tools"),
    ],
)
def test_a_path_is_written_as_a_json_path(path, written):
    assert findings.json_path(path) == written


def test_a_report_notes_each_level_in_order():
    report = Report()
    file = report.file("manifest.json")
    file.fail(["version"], "app-version", "starts with 0")
    file.warn([], "package-layout", "extra files")
    file.info(["capabilities"], "agent-licence", "a user needs: none")
    assert report.findings == [
        Finding(FAIL, "manifest.json", "$.version", "app-version", "starts with 0"),
        Finding(WARN, "manifest.json", "", "package-layout", "extra files"),
        Finding(INFO, "manifest.json", "$.capabilities", "agent-licence", "a user needs: none"),
    ]
    assert findings.failed(report.findings)
    assert not findings.failed(report.findings[1:])
    assert [finding.failed for finding in report.findings] == [True, False, False]
