import json

import requests

from fakes.kusto import TESTS, FakeKusto, kusto_error, write_suite
from fakes.tenant import run, usage_error
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import ApiError, InputError


def args(rules, tests, *more):
    return ["xdr", "detections", "test", str(rules), "--tests", str(tests), *more]


def test_each_case_is_a_row_and_all_passing_exits_0(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    kusto = FakeKusto()
    result = run(config_file, kusto, args(rules, tests, "-o", "csv"))
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        "RULE,CASE,EXPECT,ROWS,RESULT,DETAIL",
        "office-powershell,Word launches PowerShell,alert (1),1,pass,",
        "office-powershell,An admin runs PowerShell from a terminal,no alert,0,pass,",
    ]
    assert "1 rules: 2 passed, 0 failed" in result.stderr
    assert kusto.commands[-1][1].startswith(f".drop database {brand.COMMAND}_")


def test_a_failing_case_or_a_problem_exits_3(config_file, tmp_path):
    rules, tests = write_suite(tmp_path, tests=TESTS + "  - name: broken\n    expect: maybe\n")
    kusto = FakeKusto(lambda query, loaded: (["Timestamp"], [["2026-12-07"]]))
    result = run(config_file, kusto, args(rules, tests, "-o", "json"))
    assert result.exit_code == 3, result.output
    records = json.loads(result.stdout)
    written = tests / "endpoint" / "office-powershell.yaml"
    assert records[0] == {
        "rule": "office-powershell",
        "case": None,
        "expect": None,
        "count": None,
        "rows": None,
        "passed": False,
        "detail": f"{written}:25:13: expect is alert or no_alert",
    }
    assert records[1]["case"] == "Word launches PowerShell"
    assert records[1]["count"] == 1
    assert records[1]["rows"] == 1
    assert records[1]["detail"].startswith("the result has no DeviceId, which Defender needs")
    assert records[2]["detail"] == (
        "it alerted: the query returned 1 row; the result has no DeviceId, which Defender needs "
        "to raise the alert; the result has no ReportId, which Defender needs to raise the "
        "alert; the result has no DeviceName, which the rule maps; the result has no "
        "ProcessCommandLine, which the rule maps"
    )
    assert "1 rules: 0 passed, 3 failed" in result.stderr


def test_one_case_can_be_run_by_name(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    case = "An admin runs PowerShell from a terminal"
    result = run(config_file, FakeKusto(), args(rules, tests, "--case", case, "-o", "tsv"))
    assert result.exit_code == 0, result.output
    assert [line.split("\t")[1] for line in result.stdout.splitlines()] == [case]


def test_tables_of_your_own_can_be_tested_too(config_file, tmp_path):
    rule = "query: MyTable | project Timestamp, ReportId\n"
    tests = (
        "cases:\n  - name: mine\n    expect: alert\n    rows:\n      MyTable:\n"
        "        - Detail: x\n"
    )
    rules, folder = write_suite(tmp_path, rule=rule, tests=tests)
    table_file = tmp_path / "tables.json"
    table_file.write_text(
        json.dumps(
            {
                "tables": {
                    "MyTable": {"Timestamp": "datetime", "ReportId": "long", "Detail": "string"}
                }
            }
        ),
        encoding="utf-8",
    )
    kusto = FakeKusto(lambda query, loaded: (["Timestamp", "ReportId"], [[None, 1]]))
    result = run(config_file, kusto, args(rules, folder, "--tables", str(table_file), "-o", "csv"))
    assert result.exit_code == 0, result.output
    created = kusto.commands[2][1]
    assert "MyTable (['Timestamp']:datetime, ['ReportId']:long, ['Detail']:string)" in created
    assert json.loads(kusto.commands[3][1].split(" <| ")[1]) == {"Detail": "x"}


def test_the_rule_folder_and_the_tests_folder_must_be_there(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    (tmp_path / "empty").mkdir()
    for given, message in (
        (args(tmp_path / "nowhere", tests), "nowhere does not exist"),
        (args(rules, tmp_path / "elsewhere"), "there is no tests folder"),
        (args(tmp_path / "empty", tests), "there are no rule files to test"),
    ):
        result = run(config_file, FakeKusto(), given)
        assert isinstance(result.exception, InputError)
        assert message in str(result.exception)


def test_only_an_emulator_on_this_machine_is_used(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    kusto = FakeKusto()
    result = run(config_file, kusto, args(rules, tests, "--engine", "https://kusto.example.com"))
    assert isinstance(result.exception, InputError)
    assert "https://kusto.example.com is not on this machine" in str(result.exception)
    assert "docker run -d -e ACCEPT_EULA=Y" in (result.exception.hint or "")
    assert kusto.commands == []


def test_the_engine_can_be_set_in_the_environment(config_file, tmp_path, monkeypatch):
    rules, tests = write_suite(tmp_path)
    monkeypatch.setenv(brand.env_var("KUSTO_ENGINE"), "http://127.0.0.1:18080")
    seen = []
    fake = FakeKusto()

    def kusto(request):
        seen.append(request.url)
        return fake(request)

    result = run(config_file, kusto, args(rules, tests))
    assert result.exit_code == 0, result.output
    assert seen[0] == "http://127.0.0.1:18080/v1/rest/mgmt"


def test_an_emulator_that_is_not_running_exits_1_saying_how_to_start_one(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    result = run(
        config_file, lambda request: requests.ConnectionError("refused"), args(rules, tests)
    )
    assert isinstance(result.exception, ApiError)
    assert str(result.exception).endswith("is the Kusto emulator running?")


def test_a_query_the_engine_refuses_is_one_failure_at_its_place_in_the_rule(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    kusto = FakeKusto(
        lambda query, loaded: kusto_error("SYN0002", "Query operator expected.", (2, 3))
    )
    result = run(config_file, kusto, args(rules, tests, "-o", "json"))
    assert result.exit_code == 3
    rule = rules / "endpoint" / "office-powershell.yaml"
    assert json.loads(result.stdout) == [
        {
            "rule": "office-powershell",
            "case": None,
            "expect": None,
            "count": None,
            "rows": None,
            "passed": False,
            "detail": f"{rule}:6:5: the query failed: SYN0002: Query operator expected.",
        }
    ]


def test_an_unknown_option_is_a_usage_error(config_file, tmp_path):
    result = run(config_file, FakeKusto(), ["xdr", "detections", "test", "--cases", "x"])
    assert result.exit_code == 2
    assert "--cases" in usage_error(result)


def _exclusions(tmp_path, text):
    path = tmp_path / "exclusions.yaml"
    path.write_text(text, encoding="utf-8")
    return path


EXCLUDED = """\
exclusions:
  - kind: hosts
    values: [Finance-PC-07]
    rules: ["*"]
    reason: The finance team's macro host.
    expires: 2099-12-31
  - kind: hosts
    values: [old-pc]
    rules: ["*"]
    reason: Retired.
    expires: 2000-01-01
"""


def test_each_rule_runs_with_the_exclusions_in_force(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    kusto = FakeKusto()
    excluded = _exclusions(tmp_path, EXCLUDED)
    result = run(config_file, kusto, args(rules, tests, "--exclusions", str(excluded)))
    assert result.exit_code == 0, result.output
    assert "1 exclusion(s) in force, applied to 1 rule(s)" in result.stderr
    line = (
        '| where tolower(tostring(DeviceId)) !in (@"finance-pc-07") and '
        'tolower(tostring(DeviceName)) !in (@"finance-pc-07")'
    )
    assert all(query.endswith(line) for _database, query in kusto.queries)


def test_an_exclusion_file_that_cannot_be_used_stops_the_run(config_file, tmp_path):
    rules, tests = write_suite(tmp_path)
    excluded = _exclusions(tmp_path, EXCLUDED.replace("kind: hosts", "kind: host", 1))
    result = run(config_file, FakeKusto(), args(rules, tests, "--exclusions", str(excluded)))
    assert isinstance(result.exception, InputError)
    assert str(result.exception) == (
        f"{excluded}:2:11: host is not an entity mapping group: did you mean hosts?"
    )
    assert "xdr detections check --exclusions" in (result.exception.hint or "")
