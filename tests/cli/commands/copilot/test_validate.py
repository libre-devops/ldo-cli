"""copilot validate, end to end: a row per finding, JSON records, and the exit code."""

import json

from fakes import copilot
from fakes.http import routes
from fakes.tenant import run
from libre_devops_helpers.core.errors import InputError


def _no_requests():
    # Nothing is sent: any request fails the test.
    return routes({})


def test_a_package_that_keeps_the_rules_exits_0(config_file, tmp_path):
    folder = copilot.write_folder(tmp_path / "app", copilot.package_files())
    result = run(config_file, _no_requests(), ["copilot", "validate", str(folder), "-o", "csv"])
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        "LEVEL,FILE,PATH,RULE,MESSAGE",
        f"INFO,{folder / 'declarativeAgent.json'},$.capabilities,agent-licence,"
        "a user needs: none (Copilot Chat without a licence)",
    ]
    assert "0 FAIL, 0 WARN, 1 INFO (without the store rules)" in result.stderr


def test_a_failure_exits_3_and_json_gives_each_finding(config_file, tmp_path):
    manifest = copilot.manifest(manifestVersion="1.18")
    files = copilot.package_files(**{"manifest.json": manifest})
    path = copilot.write_zip(tmp_path / "app.zip", files)
    result = run(
        config_file, _no_requests(), ["copilot", "validate", str(path), "--store", "-o", "json"]
    )
    assert result.exit_code == 3, result.output
    records = json.loads(result.stdout)
    assert records[0] == {
        "level": "FAIL",
        "file": f"{path}!manifest.json",
        "path": "$.manifestVersion",
        "rule": "manifest-version",
        "message": "1.18 has no published schema, and copilotAgents needs 1.19 or later: use 1.31",
    }
    assert records[-1]["path"] is None or records[-1]["path"].startswith("$")
    assert "(with the store rules)" in result.stderr


def test_a_table_colours_each_level(config_file, tmp_path):
    files = copilot.package_files(**{"notes.md": "x"})
    path = copilot.write_zip(tmp_path / "app.zip", files)
    result = run(config_file, _no_requests(), ["copilot", "validate", str(path)])
    assert result.exit_code == 0, result.output
    assert "WARN" in result.stdout
    assert "package-layout" in result.stdout


def test_a_path_that_is_not_there_is_an_error(config_file, tmp_path):
    result = run(config_file, _no_requests(), ["copilot", "validate", str(tmp_path / "x.zip")])
    assert isinstance(result.exception, InputError)
    assert "does not exist" in str(result.exception)
