import json

from fakes.kusto import HUNT_TESTS, FakeKusto, rare_parents, write_hunts
from fakes.tenant import run, usage_error
from libre_devops_helpers.core.errors import InputError


def args(hunts, tests, *more):
    return ["xdr", "hunts", "test", str(hunts), "--tests", str(tests), *more]


def test_each_case_is_a_row_and_all_passing_exits_0(config_file, tmp_path):
    hunts, tests = write_hunts(tmp_path)
    result = run(config_file, FakeKusto(rare_parents), args(hunts, tests, "-o", "csv"))
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [
        "HUNT,CASE,EXPECT,ROWS,RESULT,DETAIL",
        "rare-parent-of-shell,A parent seen on one device,rows (1),1,pass,",
        "rare-parent-of-shell,Nothing starts a shell,no rows,0,pass,",
    ]
    assert "1 hunts: 2 passed, 0 failed" in result.stderr


def test_a_failing_case_exits_3_with_each_record_named_for_its_hunt(config_file, tmp_path):
    hunts, tests = write_hunts(tmp_path)
    kusto = FakeKusto(lambda query, loaded: (["InitiatingProcessFileName"], [["a"], ["b"]]))
    result = run(config_file, kusto, args(hunts, tests, "-o", "json"))
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout) == [
        {
            "hunt": "rare-parent-of-shell",
            "case": "A parent seen on one device",
            "expect": "rows",
            "count": 1,
            "rows": 2,
            "passed": False,
            "detail": "the query returned 2 rows, where the test expects 1; the result has no "
            "Devices, which the case expects",
        },
        {
            "hunt": "rare-parent-of-shell",
            "case": "Nothing starts a shell",
            "expect": "no_rows",
            "count": None,
            "rows": 2,
            "passed": False,
            "detail": "the query returned 2 rows, where the test expects none",
        },
    ]
    assert "1 hunts: 0 passed, 2 failed" in result.stderr


def test_hunts_and_tests_are_found_where_they_usually_are(config_file, tmp_path, monkeypatch):
    write_hunts(tmp_path, tests=HUNT_TESTS)
    monkeypatch.chdir(tmp_path)
    result = run(config_file, FakeKusto(rare_parents), ["xdr", "hunts", "test", "-o", "tsv"])
    assert result.exit_code == 0, result.output
    cases = [line.split("\t")[1] for line in result.stdout.splitlines()]
    assert cases == ["A parent seen on one device", "Nothing starts a shell"]


def test_a_folder_with_no_hunts_is_refused(config_file, tmp_path):
    _hunts, tests = write_hunts(tmp_path)
    (tmp_path / "empty").mkdir()
    result = run(config_file, FakeKusto(), args(tmp_path / "empty", tests))
    assert isinstance(result.exception, InputError)
    assert "there are no hunt files to test" in str(result.exception)


def test_an_unknown_option_is_a_usage_error(config_file):
    result = run(config_file, FakeKusto(), ["xdr", "hunts", "test", "--expect", "rows"])
    assert result.exit_code == 2
    assert "--expect" in usage_error(result)
