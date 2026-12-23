import json
import math
import os
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import requests

from fakes.http import fake_session
from fakes.kusto import (
    ENGINE,
    HUNT,
    HUNT_TESTS,
    RULE,
    TESTS,
    FakeKusto,
    kusto_error,
    office_powershell,
    rare_parents,
    write_hunts,
    write_suite,
)
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.microsoft.detections import exclusions, tables, testing
from libre_devops_helpers.microsoft.detections.emulator import KustoEmulator
from libre_devops_helpers.microsoft.detections.testing import (
    ALERT,
    NO_ALERT,
    NO_ROWS,
    ROWS,
    Case,
    CaseResult,
    When,
)

NOW = datetime(2026, 12, 7, 23, 0, tzinfo=UTC)
KNOWN = tables.defender_tables()


def suite_of(folder: Path, **texts: str) -> list[testing.RuleTests]:
    rules, tests = write_suite(folder, **texts)
    return testing.load(testing.find_rules([rules]), tests, KNOWN)


def problems_of(folder: Path, tests: str) -> list[str]:
    """Each problem with ``tests``, without the folder it was written in."""
    (rule,) = suite_of(folder, tests=tests)
    return [problem.replace(f"{folder}{os.sep}", "") for problem in rule.problems]


def ran(kusto: FakeKusto, suite: list[testing.RuleTests]) -> list[CaseResult]:
    session = fake_session(kusto)[0]
    with KustoEmulator.create(ENGINE, session=session) as emulator:
        return list(testing.run(emulator, suite, KNOWN, now=NOW))


# Finding rules and their tests ---------------------------------------------------------


def test_rules_are_found_in_files_and_folders_once_each(tmp_path):
    (tmp_path / "rules" / "b").mkdir(parents=True)
    for name in ("rules/b/two.yml", "rules/one.yaml", "rules/notes.md", "three.yaml"):
        (tmp_path / name).write_text("x: 1\n", encoding="utf-8")
    found = testing.find_rules([tmp_path / "rules", tmp_path / "three.yaml", tmp_path / "rules"])
    assert [path.relative_to(tmp_path).as_posix() for path in found] == [
        "rules/b/two.yml",
        "rules/one.yaml",
        "three.yaml",
    ]


def test_a_rule_path_that_does_not_exist_is_refused(tmp_path):
    with pytest.raises(InputError, match="does not exist"):
        testing.find_rules([tmp_path / "nowhere"])


def test_a_tests_folder_that_does_not_exist_is_refused(tmp_path):
    with pytest.raises(InputError) as caught:
        testing.find_tests(tmp_path / "tests")
    assert "there is no tests folder" in str(caught.value)
    assert "--tests" in (caught.value.hint or "")


def test_a_rule_is_read_with_the_columns_it_maps(tmp_path):
    (rule,) = suite_of(tmp_path)
    assert rule.name == "office-powershell"
    assert rule.tests == tmp_path / "tests" / "endpoint" / "office-powershell.yaml"
    assert rule.query.startswith("DeviceProcessEvents\n")
    assert rule.mapped == ["DeviceId", "DeviceName", "ProcessCommandLine"]
    assert [case.name for case in rule.cases] == [
        "Word launches PowerShell",
        "An admin runs PowerShell from a terminal",
    ]
    assert rule.problems == []


EXCLUDED = """\
exclusions:
  - kind: hosts
    values: [Finance-PC-07]
    rules: [office-powershell]
    reason: The finance team's macro host.
    expires: 2026-12-31
"""


def _exclusions(folder: Path) -> list:
    path = folder / "exclusions.yaml"
    path.write_text(EXCLUDED, encoding="utf-8")
    return exclusions.read([path]).exclusions


def test_a_rule_runs_with_the_exclusions_in_force_appended(tmp_path):
    rules, tests = write_suite(tmp_path)
    excluded = _exclusions(tmp_path)
    found = testing.find_rules([rules])
    (rule,) = testing.load(found, tests, KNOWN, excluded=excluded, today=NOW.date())
    line = (
        '| where tolower(tostring(DeviceId)) !in (@"finance-pc-07") and '
        'tolower(tostring(DeviceName)) !in (@"finance-pc-07")'
    )
    assert rule.excluded == line
    assert rule.query.endswith("ProcessCommandLine\n" + line)
    later = NOW.date() + timedelta(days=30)
    (rule,) = testing.load(found, tests, KNOWN, excluded=excluded, today=later)
    assert (rule.excluded, rule.query.endswith("ProcessCommandLine\n")) == ("", True)


def test_exclusions_need_the_day_they_are_applied_on(tmp_path):
    rules, tests = write_suite(tmp_path)
    with pytest.raises(ValueError, match="give today"):
        testing.load(testing.find_rules([rules]), tests, KNOWN, excluded=_exclusions(tmp_path))


def test_a_hunt_has_no_exclusions_applied(tmp_path):
    hunts, tests = write_hunts(tmp_path)
    found = testing.find_rules([hunts])
    excluded = _exclusions(tmp_path)
    (hunt,) = testing.load(
        found, tests, KNOWN, kind=testing.HUNT, excluded=excluded, today=NOW.date()
    )
    assert hunt.excluded == ""


def test_a_missing_path_is_named_as_what_was_asked_for(tmp_path):
    with pytest.raises(InputError) as caught:
        testing.find_rules([tmp_path / "nowhere"], what="exclusion files")
    assert caught.value.hint == "name exclusion files or a folder of them"


def test_every_column_a_rule_maps_is_found_once():
    spec = {
        "alert": {
            "custom_details": {"Command": "ProcessCommandLine", "Host": "DeviceName", "n": 3},
            "entity_mappings": {
                "hosts": [{"device_id_column": "DeviceId", "name_column": "DeviceName"}],
                "files": [{"sha1_column": "SHA1", "name": "not a column"}],
            },
        },
        "automated_actions": [{"type": "isolateDevice", "device_id_column": "DeviceId"}],
    }
    assert testing.mapped_columns(spec) == ["DeviceId", "DeviceName", "SHA1", "ProcessCommandLine"]


def test_a_rule_with_no_tests_is_a_problem(tmp_path):
    rules, tests = write_suite(tmp_path)
    (tests / "endpoint" / "office-powershell.yaml").unlink()
    (rule,) = testing.load(testing.find_rules([rules]), tests, KNOWN)
    assert rule.problems == [
        f"{rule.path}: no tests; write office-powershell.yaml in {tests} or a folder under it"
    ]


def test_two_test_files_for_one_rule_are_a_problem(tmp_path):
    rules, tests = write_suite(tmp_path)
    (tests / "more").mkdir()
    (tests / "more" / "office-powershell.yml").write_text(TESTS, encoding="utf-8")
    (rule,) = testing.load(testing.find_rules([rules]), tests, KNOWN)
    assert len(rule.problems) == 1
    assert "2 test files are named for it" in rule.problems[0]
    assert rule.cases == []


def test_two_rules_of_one_name_are_a_problem_since_terraform_names_rules_by_file(tmp_path):
    rules, tests = write_suite(tmp_path)
    (rules / "office-powershell.yml").write_text(RULE, encoding="utf-8")
    suite = testing.load(testing.find_rules([rules]), tests, KNOWN)
    assert all(
        "another rule file is named office-powershell too" in rule.problems[0] for rule in suite
    )


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("query: [unclosed\n", "not YAML"),
        ("display_name: no query\n", "the rule has no query"),
        ("query: '  '\n", "the rule has no query"),
        ("- a list\n", "the rule has no query"),
    ],
    ids=["not-yaml", "no-query", "blank-query", "list"],
)
def test_a_rule_that_cannot_run_is_a_problem_and_its_cases_do_not_run(tmp_path, text, problem):
    (rule,) = suite_of(tmp_path, rule=text)
    assert problem in rule.problems[0]
    kusto = FakeKusto()
    results = ran(kusto, [rule])
    assert [result.case for result in results] == [""]
    assert kusto.queries == []


def test_only_the_cases_asked_for_are_kept(tmp_path):
    rules, tests = write_suite(tmp_path)
    (rule,) = testing.load(
        testing.find_rules([rules]),
        tests,
        KNOWN,
        cases=["An admin runs PowerShell from a terminal"],
    )
    assert [case.name for case in rule.cases] == ["An admin runs PowerShell from a terminal"]


# Problems in a test file, each with its line and column --------------------------------


def case_a(*lines: str) -> str:
    """A test file holding one case named a, with ``lines`` indented into it."""
    return "cases:\n  - name: a\n" + "".join(f"    {line}\n" for line in lines)


ALERTS = ("expect: alert", "rows:")


@pytest.mark.parametrize(
    ("tests", "problem"),
    [
        ("cases: [unclosed\n", "not YAML: the [ never closed by ] at line 1, column 8"),
        ("- a list\n", ":1:1: a test file is a map with a list of cases"),
        ("cases: []\n", ":1:1: a test file is a map with a list of cases"),
        ("rule: x\n" + case_a("expect: no_alert"), ":1:1: rule is not a test file's key"),
        ("cases:\n  - just text\n", ":2:5: a case is a map with a name, expect and rows"),
        ("cases:\n  - expect: alert\n", ":2:5: a case needs a name"),
        (case_a("expect: yes"), ":3:13: expect is alert or no_alert"),
        (case_a("expect: alert", "cont: 1"), ":4:5: cont is not a case's key; did you mean count?"),
        (case_a("expect: alert", "count: 0"), ":4:12: count is how many rows the alert has"),
        (case_a("expect: alert", "count: true"), ":4:12: count is how many rows the alert has"),
        (case_a("expect: no_alert", "count: 2"), ":4:12: count goes with expect: alert"),
        (case_a("expect: alert", "rows: [1]"), ":4:11: rows is a map from a table's name"),
        (
            case_a(*ALERTS, "  DeviceProcesEvents: []"),
            ":5:7: there is no table DeviceProcesEvents; did you mean DeviceProcessEvents?",
        ),
        (case_a(*ALERTS, "  Nonsense: []"), ":5:7: there is no table Nonsense\n"),
        (case_a(*ALERTS, "  EmailEvents: {a: 1}"), ":5:20: EmailEvents holds a list of rows"),
        (case_a(*ALERTS, "  EmailEvents: [x]"), ":5:21: a row is a map from a column's name"),
        (
            case_a(*ALERTS, "  EmailEvents:", "    - Subjet: hi"),
            ":6:11: EmailEvents has no column Subjet; did you mean Subject?",
        ),
        (
            case_a(*ALERTS, "  EmailEvents:", "    - Timestamp: yesterday"),
            ":6:22: EmailEvents.Timestamp is a datetime column: 'yesterday' is not a time",
        ),
        (
            case_a("expect: no_alert") + "  - name: a\n    expect: alert\n",
            ":2:11: another case is named 'a' too",
        ),
    ],
    ids=[
        "not-yaml", "list", "no-cases", "top-key", "case-text", "no-name", "expect", "case-key",
        "count-zero", "count-bool", "count-no-alert", "rows-list", "table-typo", "table-unknown",
        "rows-map", "row-text", "column-typo", "value-type", "repeated-name",
    ],
)  # fmt: skip
def test_each_problem_in_a_test_file_is_said_with_where_it_is(tmp_path, tests, problem):
    found = problems_of(tmp_path, tests)
    assert any(problem in f"{item}\n" for item in found), found
    written = str(Path("tests", "endpoint", "office-powershell.yaml"))
    assert all(item.startswith(written) for item in found)


def test_every_problem_in_a_test_file_is_found_at_once(tmp_path):
    tests = (
        "cases:\n  - name: a\n    expect: alert\n    rows:\n      EmailEvents:\n"
        "        - Subjet: hi\n          Timestamp: soon\n          Subject: 7\n"
    )
    assert len(problems_of(tmp_path, tests)) == 3


def test_the_good_cases_of_a_test_file_with_a_bad_one_are_kept(tmp_path):
    tests = TESTS + "  - name: broken\n    expect: maybe\n"
    (rule,) = suite_of(tmp_path, tests=tests)
    assert [case.name for case in rule.cases] == [
        "Word launches PowerShell",
        "An admin runs PowerShell from a terminal",
    ]
    assert len(rule.problems) == 1


def test_a_test_file_that_is_not_utf8_is_a_problem(tmp_path):
    rules, tests = write_suite(tmp_path)
    (tests / "endpoint" / "office-powershell.yaml").write_bytes(b"cases: \xff\n")
    with pytest.raises(InputError, match="is not UTF-8"):
        testing.load(testing.find_rules([rules]), tests, KNOWN)


# Values, by their column's type ----------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "value", "typed"),
    [
        ("string", "powershell.exe", "powershell.exe"),
        ("string", None, None),
        ("int", 443, 443),
        ("int", -(2**31), -(2**31)),
        ("long", 2**63 - 1, 2**63 - 1),
        ("real", 1.5, 1.5),
        ("real", 2, 2),
        ("decimal", 0.1, 0.1),
        ("bool", False, False),
        ("guid", "8c5a6e1e-9a4b-4c1d-8e7f-0a1b2c3d4e5f", "8c5a6e1e-9a4b-4c1d-8e7f-0a1b2c3d4e5f"),
        ("timespan", "01:30:00", "01:30:00"),
        ("timespan", "-2.04:00:00.5", "-2.04:00:00.5"),
        ("dynamic", {"a": [1, "b"]}, {"a": [1, "b"]}),
        ("dynamic", "text", "text"),
        ("datetime", "now", When(offset=timedelta())),
        ("datetime", "-10m", When(offset=timedelta(minutes=10))),
        ("datetime", " -1h30m ", When(offset=timedelta(minutes=90))),
        ("datetime", "2026-12-01T10:00:00Z", When(fixed=datetime(2026, 12, 1, 10, tzinfo=UTC))),
    ],
)
def test_a_value_that_fits_its_column_is_taken(kind, value, typed):
    assert testing.typed(kind, value) == typed


@pytest.mark.parametrize(
    ("kind", "value", "reason"),
    [
        ("string", 443, "put the value in quotes"),
        ("string", True, "put the value in quotes"),
        ("string", {"GroupName": "Administrators"}, "write the JSON as text, in quotes"),
        ("string", ["a"], "write the JSON as text, in quotes"),
        ("int", "443", "'443' is not a whole number"),
        ("int", True, "True is not a whole number"),
        ("int", 1.5, "1.5 is not a whole number"),
        ("int", 2**31, "does not fit in 32 bits"),
        ("long", -(2**63) - 1, "does not fit in 64 bits"),
        ("real", "1.5", "'1.5' is not a number"),
        ("real", False, "False is not a number"),
        ("real", math.inf, "Kusto takes no infinity or nan"),
        ("real", math.nan, "Kusto takes no infinity or nan"),
        ("bool", "true", "'true' is not true or false"),
        ("guid", "not-a-guid", "'not-a-guid' is not a GUID"),
        ("guid", 7, "7 is not a GUID"),
        ("timespan", "1h", "'1h' is not a timespan"),
        ("datetime", "yesterday", "'yesterday' is not a time: write now, an offset"),
        ("datetime", "-10 minutes", "'-10 minutes' is not a time"),
        ("datetime", "-0m", "'-0m' is not a time"),
        ("datetime", "2026-13-01T00:00:00Z", "is not a time"),
        ("datetime", "2026-12-01", "'2026-12-01' is not a time"),
        ("datetime", 1700000000, "1700000000 is not a time"),
    ],
)
def test_a_value_that_does_not_fit_its_column_says_how_to_write_it(kind, value, reason):
    with pytest.raises(ValueError, match=re.escape(reason)):
        testing.typed(kind, value)


def test_a_time_is_set_when_the_run_starts():
    assert When(offset=timedelta(minutes=10)).at(NOW) == "2026-12-07T22:50:00.000000Z"
    later = datetime(2026, 12, 1, 12, tzinfo=UTC).astimezone()
    assert When(fixed=later).at(NOW) == "2026-12-01T12:00:00.000000Z"


# Running ----------------------------------------------------------------------------------


def test_with_no_tables_none_are_made():
    kusto = FakeKusto()
    with KustoEmulator.create(ENGINE, session=fake_session(kusto)[0]) as emulator:
        assert list(testing.run(emulator, [], {}, now=NOW)) == []
    assert [text.split()[1] for _, text in kusto.commands] == ["database", "database"]


def test_each_case_runs_alone_in_a_scratch_database(tmp_path):
    kusto = FakeKusto()
    results = ran(kusto, suite_of(tmp_path))
    assert results == [
        CaseResult("office-powershell", "Word launches PowerShell", ALERT, 1, 1, True, ""),
        CaseResult(
            "office-powershell",
            "An admin runs PowerShell from a terminal",
            NO_ALERT,
            None,
            0,
            True,
            "",
        ),
    ]
    commands = [text for _, text in kusto.commands]
    database = kusto.commands[1][0]
    assert commands[0] == f".create database {database} volatile"
    assert commands[1].startswith(".create tables AADSignInEventsBeta (")
    assert "DeviceProcessEvents (['Timestamp']:datetime" in commands[1]
    assert commands[2].startswith(".ingest inline into table DeviceProcessEvents")
    assert commands[3] == ".clear table DeviceProcessEvents data"
    assert commands[4].startswith(".ingest inline into table DeviceProcessEvents")
    assert commands[5] == f".drop database {database}"
    # Once on empty tables, to check the query runs at all, then once a case.
    assert [query for _, query in kusto.queries] == [
        RULE.split("query: |\n")[1].split("alert:")[0].replace("\n  ", "\n").removeprefix("  ")
    ] * 3


def test_rows_are_loaded_as_json_with_their_times_set(tmp_path):
    kusto = FakeKusto()
    ran(kusto, suite_of(tmp_path))
    first = kusto.commands[2][1]
    assert first.endswith(" with (format='multijson') <| " + json.dumps({
        "Timestamp": "2026-12-07T22:50:00.000000Z",
        "ReportId": 101,
        "DeviceId": "device-1",
        "DeviceName": "finance-pc-07",
        "InitiatingProcessFileName": "WINWORD.EXE",
        "FileName": "powershell.exe",
        "ProcessCommandLine": "powershell.exe -enc SQBFAFgA",
    }))  # fmt: skip


def test_several_rows_go_in_one_load_a_line_each_and_an_empty_table_loads_nothing(tmp_path):
    tests = (
        "cases:\n  - name: two\n    expect: alert\n    count: 2\n    rows:\n"
        "      EmailEvents: []\n      DeviceProcessEvents:\n"
        "        - {InitiatingProcessFileName: excel.exe, FileName: powershell.exe}\n"
        "        - {InitiatingProcessFileName: winword.exe, FileName: powershell.exe}\n"
    )
    kusto = FakeKusto()
    (result,) = ran(kusto, suite_of(tmp_path, tests=tests))
    loads = [text for _, text in kusto.commands if text.startswith(".ingest")]
    assert len(loads) == 1
    assert len(loads[0].split(" <| ")[1].splitlines()) == 2
    assert result.passed
    assert result.rows == 2


QUIET = Case("c", NO_ALERT, None, {})
LOUD = Case("c", ALERT, None, {})
ALL = ["Timestamp", "ReportId", "Sha"]


@pytest.mark.parametrize(
    ("case", "columns", "rows", "detail"),
    [
        (QUIET, ALL, 0, ""),
        (QUIET, ALL, 1, "it alerted: the query returned 1 row"),
        (QUIET, ALL, 3, "it alerted: the query returned 3 rows"),
        (LOUD, ALL, 0, "no alert: the query returned no rows"),
        (LOUD, ALL, 4, ""),
        (Case("c", ALERT, 2, {}), ALL, 3, "the query returned 3 rows, where the test expects 2"),
        (
            LOUD,
            ["Timestamp", "Sha"],
            1,
            "the result has no ReportId, which Defender needs to raise the alert",
        ),
        (
            LOUD,
            ["ReportId", "Host"],
            0,
            "no alert: the query returned no rows; the result has no Timestamp, which Defender "
            "needs to raise the alert; the result has no Sha, which the rule maps",
        ),
    ],
    ids=["quiet", "noisy", "noisier", "silent", "alerted", "count", "required", "everything"],
)
def test_a_case_passes_only_when_it_alerts_as_expected_with_the_columns_needed(
    case, columns, rows, detail
):
    required, mapped = ["Timestamp", "ReportId"], ["Sha", "ReportId"]
    passed, said = testing.verdict(case, required, mapped, columns, rows)
    assert (passed, said) == (detail == "", detail)


def test_a_query_the_engine_refuses_is_one_failure_where_it_is_and_its_cases_do_not_run(
    tmp_path,
):
    kusto = FakeKusto(
        lambda query, loaded: kusto_error("SYN0002", "Query operator expected.", (2, 3))
    )
    (result,) = ran(kusto, suite_of(tmp_path))
    rule = Path("rules", "endpoint", "office-powershell.yaml")
    assert result == CaseResult(
        "office-powershell",
        "",
        "",
        None,
        None,
        False,
        f"{tmp_path / rule}:6:5: the query failed: SYN0002: Query operator expected.",
    )
    assert len(kusto.queries) == 1
    assert not any(text.startswith(".ingest") for _, text in kusto.commands)


def test_a_name_the_engine_cannot_resolve_is_placed_with_the_name_meant(tmp_path):
    def refuse(query, loaded):
        return kusto_error(
            "SEM0100",
            "'where' operator: Failed to resolve table or column or scalar or graph expression "
            "named 'FileNme'",
        )

    rule = RULE.replace(
        '| where FileName == "powershell.exe"', '| where FileNme == "powershell.exe"'
    )
    (result,) = ran(FakeKusto(refuse), suite_of(tmp_path, rule=rule))
    assert result.detail.endswith(
        "office-powershell.yaml:7:11: the query failed: SEM0100: 'where' operator: Failed to "
        "resolve table or column or scalar or graph expression named 'FileNme'; did you mean "
        "FileName?"
    )


def _tuned(folder: Path) -> list[testing.RuleTests]:
    """The suite with an exclusion in force on its rule."""
    rules, tests = write_suite(folder)
    found = testing.find_rules([rules])
    return testing.load(found, tests, KNOWN, excluded=_exclusions(folder), today=NOW.date())


def test_a_query_that_runs_but_not_with_its_exclusions_line_says_which_is_at_fault(tmp_path):
    def answer(query, loaded):
        if "!in" in query:
            return kusto_error(
                "SEM0100", "'where' operator: Failed to resolve scalar expression named 'DeviceId'"
            )
        return office_powershell(query, loaded)

    kusto = FakeKusto(answer)
    (result,) = ran(kusto, _tuned(tmp_path))
    rule = tmp_path / "rules" / "endpoint" / "office-powershell.yaml"
    assert result.detail == (
        f"{rule}:4:8: the query runs, but not with the line its exclusions append, "
        '| where tolower(tostring(DeviceId)) !in (@"finance-pc-07") and '
        "tolower(tostring(DeviceName)) !in (@\"finance-pc-07\"): SEM0100: 'where' operator: "
        "Failed to resolve scalar expression named 'DeviceId'"
    )
    # The query with the line, then alone to see which is at fault; no case runs.
    assert [query.count("!in") for _, query in kusto.queries] == [2, 0]


def test_a_query_refused_with_or_without_its_exclusions_is_placed_as_it_is_written(tmp_path):
    kusto = FakeKusto(
        lambda query, loaded: kusto_error("SYN0002", "Query operator expected.", (2, 3))
    )
    (result,) = ran(kusto, _tuned(tmp_path))
    assert result.detail.endswith(
        "office-powershell.yaml:6:5: the query failed: SYN0002: Query operator expected."
    )
    assert len(kusto.queries) == 2


def test_a_query_that_fails_only_on_a_cases_rows_fails_that_case_where_it_is(tmp_path):
    def answer(query, loaded):
        if loaded.get("DeviceProcessEvents"):
            return kusto_error("SEM0001", "division by zero", (4, 12))
        return ["Timestamp"], []

    results = ran(FakeKusto(answer), suite_of(tmp_path))
    assert [(result.case, result.passed) for result in results] == [
        ("Word launches PowerShell", False),
        ("An admin runs PowerShell from a terminal", False),
    ]
    assert results[0].detail.endswith(
        "office-powershell.yaml:8:14: the query failed: SEM0001: division by zero"
    )
    assert results[0].rows is None


def test_each_rules_query_is_checked_on_tables_emptied_of_the_last_rules_rows(tmp_path):
    rules, tests = write_suite(tmp_path)
    for name in ("second", "third"):
        (rules / "endpoint" / f"{name}.yaml").write_text(RULE, encoding="utf-8")
        (tests / "endpoint" / f"{name}.yaml").write_text(TESTS, encoding="utf-8")
    suite = testing.load(testing.find_rules([rules]), tests, KNOWN)
    seen = []

    def answer(query, loaded):
        seen.append(sum(len(rows) for rows in loaded.values()))
        return office_powershell(query, loaded)

    results = ran(FakeKusto(answer), suite)
    assert all(result.passed for result in results)
    # Each rule's check (every third query) sees no rows, after the last rule's case had one.
    assert seen == [0, 1, 1] * 3


def test_rows_the_engine_will_not_load_fail_the_case(tmp_path):
    kusto = FakeKusto()
    kusto.refuse[".ingest"] = kusto_error("BadRequest_InvalidData", "cannot parse the row")
    results = ran(kusto, suite_of(tmp_path))
    assert [result.detail for result in results] == [
        "the rows could not be loaded: BadRequest_InvalidData: cannot parse the row"
    ] * 2
    assert len(kusto.queries) == 1  # the query's check, before any rows


def test_an_emulator_that_stops_answering_ends_the_run(tmp_path):
    kusto = FakeKusto()
    kusto.refuse[".clear"] = requests.ConnectionError("gone")
    with pytest.raises(ApiError, match="failed after 1 attempts"):
        ran(kusto, suite_of(tmp_path))
    gone = FakeKusto(lambda query, loaded: requests.ConnectionError("gone"))
    with pytest.raises(ApiError):
        ran(gone, suite_of(tmp_path / "again"))


def test_a_rule_file_that_is_not_utf8_is_a_problem(tmp_path):
    rules, tests = write_suite(tmp_path)
    (rules / "endpoint" / "office-powershell.yaml").write_bytes(b"query: caf\xe9\n")
    (rule,) = testing.load(testing.find_rules([rules]), tests, KNOWN)
    assert len(rule.problems) == 1
    assert "UTF-8" in rule.problems[0]
    assert rule.query == ""


def test_an_emulator_that_stops_answering_during_a_case_ends_the_run(tmp_path):
    def answer(query, loaded):
        if loaded.get("DeviceProcessEvents"):
            return requests.ConnectionError("gone")
        return office_powershell(query, loaded)

    with pytest.raises(ApiError):
        ran(FakeKusto(answer), suite_of(tmp_path))


def test_problems_come_before_the_cases_that_could_run(tmp_path):
    tests = TESTS + "  - name: broken\n    expect: maybe\n"
    results = ran(FakeKusto(), suite_of(tmp_path, tests=tests))
    assert [(result.case, result.passed) for result in results] == [
        ("", False),
        ("Word launches PowerShell", True),
        ("An admin runs PowerShell from a terminal", True),
    ]
    assert results[0].detail.endswith(":25:13: expect is alert or no_alert")


# Hunts -------------------------------------------------------------------------------


def hunts_of(folder: Path, *, hunt: str = HUNT, tests: str = HUNT_TESTS) -> list[testing.RuleTests]:
    hunts, folder_of_tests = write_hunts(folder, hunt=hunt, tests=tests)
    return testing.load(testing.find_rules([hunts]), folder_of_tests, KNOWN, kind=testing.HUNT)


def hunt_problems(folder: Path, tests: str) -> list[str]:
    """Each problem with a hunt's ``tests``, without the folder it was written in."""
    (hunt,) = hunts_of(folder, tests=tests)
    return [problem.replace(f"{folder}{os.sep}", "") for problem in hunt.problems]


def test_a_hunt_is_read_with_its_cases_and_maps_no_columns(tmp_path):
    (hunt,) = hunts_of(tmp_path, hunt=HUNT + "alert:\n  custom_details:\n    Parent: Parent\n")
    assert (hunt.name, hunt.kind, hunt.problems, hunt.mapped) == (
        "rare-parent-of-shell",
        testing.HUNT,
        [],
        [],
    )
    assert [(case.name, case.expect, case.count, case.columns) for case in hunt.cases] == [
        ("A parent seen on one device", ROWS, 1, ("InitiatingProcessFileName", "Devices")),
        ("Nothing starts a shell", NO_ROWS, None, ()),
    ]


def test_a_hunts_result_needs_none_of_the_columns_an_alert_needs(tmp_path):
    results = ran(FakeKusto(rare_parents), hunts_of(tmp_path))
    assert [(result.case, result.rows, result.passed, result.detail) for result in results] == [
        ("A parent seen on one device", 1, True, ""),
        ("Nothing starts a shell", 0, True, ""),
    ]


HUNT_CASE = "cases:\n  - name: c\n    rows: {}\n"


@pytest.mark.parametrize(
    ("case", "problem"),
    [
        (
            "    expect: alert\n",
            "tests/hunts/endpoint/rare-parent-of-shell.yaml:4:13: expect is rows or no_rows",
        ),
        (
            "    expect: no_rows\n    count: 2\n",
            "tests/hunts/endpoint/rare-parent-of-shell.yaml:5:12: count goes with expect: rows",
        ),
        (
            "    expect: rows\n    count: 0\n",
            "tests/hunts/endpoint/rare-parent-of-shell.yaml:5:12: count is how many rows the "
            "hunt returns: 1 or more",
        ),
        (
            "    expect: rows\n    columns: Devices\n",
            "tests/hunts/endpoint/rare-parent-of-shell.yaml:5:14: columns is a list of the "
            "columns the result must have",
        ),
        (
            "    expect: rows\n    columns: [Devices, 3]\n",
            "tests/hunts/endpoint/rare-parent-of-shell.yaml:5:14: columns is a list of the "
            "columns the result must have",
        ),
    ],
    ids=["alert", "count-quiet", "count-zero", "columns-text", "columns-number"],
)
def test_each_problem_in_a_hunts_test_file_is_said_with_where_it_is(tmp_path, case, problem):
    problems = hunt_problems(tmp_path, HUNT_CASE + case)
    assert problems == [problem.replace("/", os.sep)]


def test_columns_are_a_hunts_case_key_and_not_a_rules(tmp_path):
    tests = TESTS.replace("    count: 1\n", "    count: 1\n    columns: [DeviceId]\n")
    (problem,) = problems_of(tmp_path, tests)
    assert problem.startswith(os.path.join("tests", "endpoint", "office-powershell.yaml:6:5: "))
    assert problem.endswith("columns is not a case's key")


def test_two_hunts_of_one_name_are_a_problem(tmp_path):
    hunts, tests = write_hunts(tmp_path)
    (hunts / "email").mkdir()
    (hunts / "email" / "rare-parent-of-shell.yaml").write_text(HUNT, encoding="utf-8")
    suite = testing.load(testing.find_rules([hunts]), tests, KNOWN, kind=testing.HUNT)
    assert (
        suite[0]
        .problems[0]
        .endswith(
            "another hunt file is named rare-parent-of-shell too, and a hunt's tests are found by "
            "its file name"
        )
    )


def test_a_hunt_with_no_query_is_a_problem(tmp_path):
    (hunt,) = hunts_of(tmp_path, hunt="title: nothing to run\n")
    assert hunt.problems == [f"{hunt.path}: the hunt has no query"]


@pytest.mark.parametrize(
    ("case", "columns", "rows", "detail"),
    [
        (Case("c", ROWS, None, {}), ["A"], 2, ""),
        (Case("c", ROWS, None, {}), ["A"], 0, "the query returned no rows"),
        (Case("c", NO_ROWS, None, {}), ["A"], 0, ""),
        (
            Case("c", NO_ROWS, None, {}),
            ["A"],
            2,
            "the query returned 2 rows, where the test expects none",
        ),
        (Case("c", ROWS, 3, {}), ["A"], 1, "the query returned 1 row, where the test expects 3"),
        (
            Case("c", ROWS, None, {}, ("A", "Devices")),
            ["A"],
            1,
            "the result has no Devices, which the case expects",
        ),
    ],
    ids=["rows", "none", "quiet", "noisy", "count", "columns"],
)
def test_a_hunts_case_passes_when_it_returns_what_the_case_says(case, columns, rows, detail):
    assert testing.verdict(case, [], [], columns, rows) == (detail == "", detail)


# Inputs and output rows: the keys Copilot agents' queries add ---------------------------------

QUERIES = testing.Kind(
    "query",
    ROWS,
    NO_ROWS,
    (*testing.HUNT_CASE_KEYS, "inputs", "output"),
    alerts=False,
    named_by="a query's tests are found by its name",
    counted="how many rows the query returns",
    plural="queries",
)


def query_tests(folder: Path, cases: str, *, only=()) -> testing.RuleTests:
    """A query rule read with the test file holding ``cases``."""
    tests = folder / "tests"
    tests.mkdir()
    (tests / "q.yaml").write_text(cases, encoding="utf-8")
    rule = testing.RuleTests("q", folder / "q.kql", QUERIES)
    testing.read_tests(rule, testing.find_tests(tests)["q"], tests, KNOWN, cases=only)
    return rule


def test_a_case_gives_inputs_as_text_and_output_rows(tmp_path):
    rule = query_tests(
        tmp_path,
        "cases:\n"
        "  - name: a\n"
        "    inputs: {Hours: 4, Strict: true, Off: false, Name: ana, Ratio: 0.5}\n"
        "    expect: rows\n"
        "    output:\n"
        "      - {DeviceName: web01, Devices: 2}\n"
        "  - name: b\n"
        "    expect: no_rows\n",
        only=["a"],
    )
    assert rule.problems == []
    (case,) = rule.cases
    assert case.inputs == {
        "Hours": "4",
        "Strict": "true",
        "Off": "false",
        "Name": "ana",
        "Ratio": "0.5",
    }
    assert case.output == ({"DeviceName": "web01", "Devices": 2},)
    assert QUERIES.nouns == "queries"
    assert testing.HUNT.nouns == "hunts"


@pytest.mark.parametrize(
    ("case", "problem"),
    [
        (
            "    inputs: [a]\n    expect: rows\n",
            "inputs is a map from an input's name to its value",
        ),
        ("    inputs: {A: [1]}\n    expect: rows\n", "A is a value written as text or a number"),
        ("    expect: rows\n    output: {A: 1}\n", "output is a list of rows, each the columns"),
        ("    expect: rows\n    output: [{}]\n", "output is a list of rows, each the columns"),
        ("    expect: no_rows\n    output: [{A: 1}]\n", "output goes with expect: rows"),
    ],
)
def test_inputs_and_output_that_cannot_be_used(tmp_path, case, problem):
    rule = query_tests(tmp_path, f"cases:\n  - name: a\n{case}")
    assert len(rule.problems) == 1
    assert problem in rule.problems[0]


def test_inputs_are_not_a_hunts_case_key(tmp_path):
    problems = hunt_problems(
        tmp_path, HUNT_TESTS.replace("    count: 1\n", "    inputs: {A: 1}\n", 1)
    )
    assert any("inputs is not a case's key" in problem for problem in problems)


def test_a_case_runs_the_query_it_filled_and_its_output_is_matched(tmp_path):
    rule = query_tests(
        tmp_path,
        "cases:\n"
        "  - name: matched\n    expect: rows\n    output: [{Devices: 2}]\n"
        "  - name: missed\n    expect: rows\n    output: [{Devices: 3}]\n",
    )
    rule.query = rule.written = "T | where X > {{Hours}}"
    rule.cases = [replace(case, query="T | where X > 4") for case in rule.cases]
    seen = []

    def answer(query, tables):
        seen.append(query)
        return ["Devices"], [[2]]

    results = ran(FakeKusto(answer), [rule])
    assert seen == ["T | where X > 4"] * 3
    assert [(result.case, result.passed) for result in results] == [
        ("matched", True),
        ("missed", False),
    ]
    assert results[1].detail.startswith("no result row matches output[0] {Devices: 3}")


def test_a_filled_query_the_engine_refuses_is_said_as_filled(tmp_path):
    rule = query_tests(tmp_path, "cases:\n  - name: a\n    expect: rows\n")
    rule.query = rule.written = "T | take {{Count}}"
    rule.cases = [replace(rule.cases[0], query="T | take x")]
    refused = FakeKusto(lambda query, tables: kusto_error("SYN0002", "A recognition error"))
    (result,) = ran(refused, [rule])
    assert not result.passed
    assert "the query failed" in result.detail
