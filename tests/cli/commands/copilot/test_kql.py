"""copilot test, end to end over a fake Kusto emulator: a row per case, and the exit code."""

import json

from fakes.kusto import QUERY_TESTS, FakeKusto, open_incidents, write_queries
from fakes.tenant import run, usage_error
from libre_devops_helpers.core.errors import InputError


def _args(paths, *more):
    return [
        "copilot",
        "test",
        str(paths["queries"]),
        "--tests",
        str(paths["tests"]),
        "--tables",
        str(paths["tables"]),
        *more,
    ]


def test_each_case_is_a_row_and_all_passing_exits_0(config_file, tmp_path):
    paths = write_queries(tmp_path)
    kusto = FakeKusto(open_incidents)
    result = run(config_file, kusto, _args(paths, "-o", "csv"))
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        "QUERY,CASE,EXPECT,ROWS,RESULT,DETAIL",
        "open-incidents,Open incidents by severity,rows (1),1,pass,",
        "open-incidents,Closed incidents alone make an empty queue,no rows,0,pass,",
    ]
    assert "1 queries: 2 passed, 0 failed" in result.stderr
    assert all("ago(24h)" in text for _database, text in kusto.queries)
    (created,) = [text for _database, text in kusto.commands if text.startswith(".create tables")]
    # A query that names only tables of its own runs where Defender's and Sentinel's are too.
    assert "incidents (['IncidentId']:string, ['Severity']:string" in created
    assert "SigninLogs (" in created
    assert "DeviceInfo (" in created


def test_a_wrong_expectation_fails_and_exits_3(config_file, tmp_path):
    paths = write_queries(tmp_path, tests=QUERY_TESTS.replace("Open: 2}", "Open: 3}"))
    result = run(config_file, FakeKusto(open_incidents), _args(paths, "-o", "json"))
    assert result.exit_code == 3, result.output
    records = json.loads(result.stdout)
    assert records[0]["query"] == "open-incidents"
    assert records[0]["passed"] is False
    assert records[0]["detail"] == (
        "no result row matches output[0] {Severity: High, Open: 3}; nearest: "
        "{Severity: High, Open: 2}"
    )
    assert "1 queries: 1 passed, 1 failed" in result.stderr


def test_one_case_and_a_target_can_be_chosen(config_file, tmp_path):
    paths = write_queries(tmp_path)
    case = "Closed incidents alone make an empty queue"
    result = run(
        config_file,
        FakeKusto(open_incidents),
        _args(paths, "--case", case, "--target", "none", "-o", "csv"),
    )
    assert result.exit_code == 0, result.output
    assert len(result.stdout.splitlines()) == 2


def test_a_target_that_is_not_one_is_refused(config_file, tmp_path):
    paths = write_queries(tmp_path)
    result = run(config_file, FakeKusto(), _args(paths, "--target", "splunk"))
    assert isinstance(result.exception, InputError)
    assert "--target splunk is not one of auto, defender, sentinel, none" in str(result.exception)


def test_a_folder_with_no_queries_is_refused(config_file, tmp_path):
    (tmp_path / "tests").mkdir()
    args = ["copilot", "test", str(tmp_path), "--tests", str(tmp_path / "tests")]
    result = run(config_file, FakeKusto(), args)
    assert isinstance(result.exception, InputError)
    assert "there are no queries to test" in str(result.exception)


def test_paths_are_needed(config_file):
    result = run(config_file, FakeKusto(), ["copilot", "test"])
    assert result.exit_code == 2
    assert "Missing argument" in usage_error(result)
