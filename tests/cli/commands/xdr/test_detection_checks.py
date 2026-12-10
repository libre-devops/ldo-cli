import json
from datetime import datetime
from pathlib import Path

from fakes.kusto import RULE, write_suite
from fakes.tenant import run
from libre_devops_helpers.cli.commands.xdr import detection_checks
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


def _action_types(tmp_path, *values):
    path = tmp_path / "action-types.json"
    listed = [{"TableName": "DeviceProcessEvents", "ActionTypes": list(values)}]
    path.write_text(json.dumps(listed), encoding="utf-8")
    return path


TYPED = RULE.replace("in~", "in").replace(
    '| where FileName == "powershell.exe"',
    '| where ActionType == "ProcesCreated" and FileName == "powershell.exe"',
)


def test_action_types_are_checked_against_the_lists_given(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=TYPED)
    listed = _action_types(tmp_path, "ProcessCreated")
    result = run(config_file, None, args(str(rules), "--action-types", str(listed), "-o", "json"))
    assert result.exit_code == 3, result.output
    (found,) = json.loads(result.stdout)
    assert (found["line"], found["column"], found["rule"]) == (7, 25, "action-type")
    assert found["message"].endswith('did you mean "ProcessCreated"?')


def test_a_second_list_adds_to_the_first(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=TYPED)
    first = _action_types(tmp_path, "ProcessCreated")
    second = tmp_path / "ours.yaml"
    second.write_text(
        "- TableName: DeviceProcessEvents\n  ActionTypes: [ProcesCreated]\n", encoding="utf-8"
    )
    more = ["--action-types", str(first), "--action-types", str(second)]
    result = run(config_file, None, args(str(rules), *more))
    assert result.exit_code == 0, result.output


def test_without_lists_action_types_are_not_checked(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=TYPED)
    result = run(config_file, None, args(str(rules)))
    assert result.exit_code == 0, result.output


def _exclusions(tmp_path, expires, rules="[office-powershell]"):
    path = tmp_path / "exclusions" / "hosts.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        "exclusions:\n  - kind: hosts\n    values: [finance-pc-07]\n"
        f"    rules: {rules}\n    reason: The finance macro host.\n    expires: {expires}\n",
        encoding="utf-8",
    )
    return path.parent


def test_exclusions_are_checked_against_the_rules(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=RULE.replace("in~", "in"))
    folder = _exclusions(tmp_path, "2099-12-31")
    result = run(config_file, None, args(str(rules), "--exclusions", str(folder)))
    assert result.exit_code == 0, result.output
    assert "1 rule file(s), 0 continuous, 1 exclusion(s) in 1 file(s): 0 error(s)" in result.stderr


def test_an_expired_exclusion_or_an_unknown_rule_exits_3(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path, rule=RULE.replace("in~", "in"))
    folder = _exclusions(tmp_path, "2000-01-01", rules="[office-powershel]")
    result = run(config_file, None, args(str(rules), "--exclusions", str(folder), "-o", "json"))
    assert result.exit_code == 3, result.output
    found = [
        (record["line"], record["severity"], record["message"])
        for record in json.loads(result.stdout)
    ]
    assert found == [
        (
            6,
            "error",
            "expired on 2000-01-01, so it is not applied: renew it with a new date and reason, "
            "or delete it",
        ),
        (
            4,
            "error",
            "no rule is named office-powershel, by its id or its file name: did you mean "
            "office-powershell?",
        ),
    ]


class _Noon(datetime):
    """The command's clock, held at one moment, so that no test reads the real one."""

    @classmethod
    def now(cls, tz=None):
        return cls(2027, 1, 15, 12, tzinfo=tz)


def test_an_exclusion_near_its_date_is_a_warning(config_file, tmp_path, monkeypatch):
    monkeypatch.setattr(detection_checks, "datetime", _Noon)
    rules, _tests = write_suite(tmp_path, rule=RULE.replace("in~", "in"))
    folder = _exclusions(tmp_path, "2027-01-25")
    result = run(config_file, None, args(str(rules), "--exclusions", str(folder), "-o", "csv"))
    assert result.exit_code == 0, result.output
    assert ',warning,exclusion,"expires in 10 day(s)' in result.stdout
    assert "0 error(s), 1 warning(s)" in result.stderr


def test_an_exclusions_path_that_does_not_exist_is_named(config_file, tmp_path):
    rules, _tests = write_suite(tmp_path)
    result = run(config_file, None, args(str(rules), "--exclusions", str(tmp_path / "none")))
    assert isinstance(result.exception, InputError)
    assert result.exception.hint == "name exclusion files or a folder of them"
