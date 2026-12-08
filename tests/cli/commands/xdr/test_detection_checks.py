import json
from pathlib import Path

from fakes.kusto import RULE, write_suite
from fakes.tenant import run
from libre_devops_helpers.core.errors import InputError

CONTINUOUS = RULE.replace("frequency: PT1H", "frequency: PT0S")


def args(*more):
    return ["xdr", "detections", "check", *more]


def test_rules_within_the_limits_pass(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=RULE.replace("in~", "in"))
    result = run(config_file, None, args(str(rules)))
    assert result.exit_code == 0, result.output
    assert "1 rule file(s), 0 continuous: 0 error(s), 0 warning(s)" in result.stderr


def test_a_problem_is_placed_in_the_rule_and_exits_3(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=CONTINUOUS)
    result = run(config_file, None, args(str(rules), "-o", "json"))
    assert result.exit_code == 3, result.output
    written = rules / "endpoint" / "office-powershell.yaml"
    assert json.loads(result.stdout) == [
        {
            "file": str(written),
            "line": 6,
            "column": 37,
            "severity": "error",
            "rule": "continuous-operator",
            "message": "in~ is not one of the operators a continuous rule may use: write "
            "=~ ... or =~ ..., or tolower(...) in (...) instead",
        }
    ]
    assert "1 rule file(s), 1 continuous: 1 error(s), 0 warning(s)" in result.stderr


def test_the_rules_folder_is_the_default(config_file, tmp_path, monkeypatch):
    write_suite(tmp_path, rule=CONTINUOUS)
    monkeypatch.chdir(tmp_path)
    result = run(config_file, None, args("-o", "csv"))
    assert result.exit_code == 3, result.output
    written = Path("rules", "endpoint", "office-powershell.yaml")
    assert result.stdout.splitlines()[1].startswith(f"{written},6,37,")


def test_no_rule_files_is_an_error(config_file, tmp_path):
    (tmp_path / "rules").mkdir()
    result = run(config_file, None, args(str(tmp_path / "rules")))
    assert isinstance(result.exception, InputError)
    assert "there are no rule files to check" in str(result.exception)
