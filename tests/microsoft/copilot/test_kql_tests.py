"""Copilot agents' KQL to test: .kql files and the KQL skills of Security Copilot manifests,
the tables each runs on, and each case's inputs filled in."""

from pathlib import Path

import pytest

from fakes import copilot
from fakes.kusto import QUERY, QUERY_TESTS, write_queries
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import kql_tests
from libre_devops_helpers.microsoft.detections import tables


def _kql(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_kql_files_and_manifests_are_found_in_folders(tmp_path):
    _kql(tmp_path, "a/one.kql", "T | take 1")
    _kql(tmp_path, ".hidden/two.kql", "T")
    copilot.write_yaml(tmp_path / "b" / "agent.yaml", copilot.security_copilot())
    (tmp_path / "b" / "notes.yaml").write_text("a: 1\n")
    (tmp_path / "b" / "broken.yaml").write_text("a: [\n")
    (tmp_path / "readme.md").write_text("x")
    found = kql_tests.find([tmp_path])
    assert [(query.name, query.path.name) for query in found] == [
        ("one", "one.kql"),
        ("RecentSignIns", "agent.yaml"),
    ]


def test_a_path_that_is_not_there_or_not_a_manifest_is_refused(tmp_path):
    with pytest.raises(InputError, match="does not exist"):
        kql_tests.find([tmp_path / "missing"])
    (tmp_path / "notes.yaml").write_text("a: 1\n")
    with pytest.raises(InputError, match="is not a Security Copilot manifest"):
        kql_tests.find([tmp_path / "notes.yaml"])
    (tmp_path / "broken.yaml").write_text("a: [\n")
    with pytest.raises(InputError, match="cannot be read"):
        kql_tests.find([tmp_path / "broken.yaml"])
    with pytest.raises(ValueError, match="target is one of"):
        kql_tests.find([], target="splunk")


@pytest.mark.parametrize(
    ("name", "text", "target", "tables"),
    [
        ("alerts.defender.kql", "IdentityInfo", kql_tests.AUTO, kql_tests.DEFENDER),
        ("identities.sentinel.kql", "IdentityInfo", kql_tests.AUTO, kql_tests.SENTINEL),
        ("a.kql", "DeviceTvmSoftwareInventory | take 1", kql_tests.AUTO, kql_tests.DEFENDER),
        ("a.kql", "DeviceProcessEvents | take 1", kql_tests.AUTO, kql_tests.DEFENDER),
        ("a.kql", "SigninLogs | take 1", kql_tests.AUTO, kql_tests.SENTINEL),
        ("a.kql", "IdentityInfo | take 1", kql_tests.AUTO, kql_tests.DEFENDER),
        (
            "a.kql",
            "SigninLogs | join DeviceTvmSoftwareInventory on X",
            kql_tests.AUTO,
            kql_tests.DEFENDER,
        ),
        ("a.kql", "MyTable", kql_tests.AUTO, kql_tests.DEFENDER),
        ("defender.kql", "SigninLogs", kql_tests.AUTO, kql_tests.SENTINEL),
        ("a.kql", "SigninLogs", kql_tests.NONE, kql_tests.NONE),
    ],
)
def test_a_kql_file_runs_on_the_tables_of_its_product(tmp_path, name, text, target, tables):
    (query,) = kql_tests.find([_kql(tmp_path, name, text)], target=target)
    assert query.tables == tables


def test_an_empty_kql_file_cannot_be_tested(tmp_path):
    (query,) = kql_tests.find([_kql(tmp_path, "a.kql", "\n")])
    assert query.problems == [f"{tmp_path / 'a.kql'}: the file holds no query"]


def test_a_manifest_s_kql_skills_with_their_targets_and_defaults(tmp_path):
    document = copilot.security_copilot()
    skill = document["SkillGroups"][1]["Skills"][0]
    skill["Inputs"][1]["DefaultValue"] = "1d"
    document["SkillGroups"][1]["Skills"].append(
        {"Name": "Remote", "Settings": {"Target": "Defender", "TemplateUrl": "https://x/q.kql"}}
    )
    document["SkillGroups"][1]["Skills"].append("x")
    document["SkillGroups"].append(
        {"Format": "Kql", "Skills": [{"Settings": {"Target": "Kusto", "Template": "T"}}]}
    )
    document["SkillGroups"].append("x")
    path = copilot.write_yaml(tmp_path / "agent.yaml", document)
    found = kql_tests.find([path])
    assert [(query.name, query.tables) for query in found] == [
        ("RecentSignIns", kql_tests.SENTINEL),
        ("Remote", kql_tests.DEFENDER),
        ("skill ['SkillGroups', 2, 'Skills', 0]", kql_tests.NONE),
    ]
    assert found[0].defaults == {"Lookback": "1d"}
    assert found[0].text.startswith("SigninLogs\n")
    assert found[0].source.line > 1
    assert (
        found[1]
        .problems[0]
        .endswith(
            "Remote has no Template to test (a TemplateUrl or TemplateFile is read when the "
            "skill runs)"
        )
    )


def test_tables_are_a_workspace_s_or_defender_s_or_none_with_extra_on_top():
    extra = {"MyTable": {"A": "string"}}
    assert set(kql_tests.known_tables(kql_tests.NONE, extra)) == {"MyTable"}
    defender = kql_tests.known_tables(kql_tests.DEFENDER, extra)
    assert defender["IdentityInfo"] == tables.defender_tables()["IdentityInfo"]
    assert "Timestamp" in defender["DeviceProcessEvents"]
    assert "SigninLogs" in defender
    assert "MyTable" in defender
    sentinel = kql_tests.known_tables(kql_tests.SENTINEL, {})
    assert "DeviceTvmSoftwareInventory" not in sentinel
    # Azure Monitor's reference lists TimeGenerated, and no Timestamp, for the workspace copy.
    assert "TimeGenerated" in sentinel["DeviceProcessEvents"]
    assert "Timestamp" not in sentinel["DeviceProcessEvents"]


def _loaded(tmp_path, tests=QUERY_TESTS, query=QUERY, **options):
    paths = write_queries(tmp_path, tests=tests)
    (paths["queries"] / "open-incidents.kql").write_text(query, encoding="utf-8")
    extra = tables.read_tables(paths["tables"])
    found = kql_tests.find([paths["queries"]], target=kql_tests.NONE)
    return kql_tests.load(found, paths["tests"], extra, **options)


def test_each_case_runs_the_query_with_its_inputs_filled(tmp_path):
    ((known, (rule,)),) = _loaded(tmp_path)
    assert set(known) == {"incidents"}  # target none: only the tables given
    assert rule.problems == []
    assert [case.query.splitlines()[2] for case in rule.cases] == [
        "| where CreatedTime > ago(24h)"
    ] * 2


def test_a_default_fills_what_a_case_leaves_out(tmp_path):
    document = copilot.security_copilot()
    document["SkillGroups"][1]["Skills"][0]["Inputs"][1]["DefaultValue"] = "1d"
    path = copilot.write_yaml(tmp_path / "agent.yaml", document)
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "RecentSignIns.yaml").write_text(
        "cases:\n  - name: a\n    inputs: {Account: ana}\n    expect: no_rows\n"
    )
    ((_known, (rule,)),) = kql_tests.load(kql_tests.find([path]), tests, {})
    assert rule.problems == []
    assert "ago(1d)" in rule.cases[0].query
    assert "=~ 'ana'" in rule.cases[0].query


def test_a_case_that_leaves_a_placeholder_empty_or_names_another_is_a_problem(tmp_path):
    tests = (
        "cases:\n"
        "  - name: empty\n    expect: no_rows\n"
        "  - name: misspelt\n    inputs: {LookbackHour: 1}\n    expect: no_rows\n"
        "  - name: fine\n    inputs: {LookbackHours: 1}\n    expect: no_rows\n"
    )
    ((_known, (rule,)),) = _loaded(tmp_path, tests=tests)
    assert [case.name for case in rule.cases] == ["fine"]
    written = tmp_path / "tests" / "open-incidents.yaml"
    empty = "gives no value for {{LookbackHours}}: add it to the case's inputs"
    other = "the query has no {{LookbackHour}}; did you mean LookbackHours?"
    assert rule.problems == [
        f"{written}: case 'empty': {empty}",
        f"{written}: case 'misspelt': {empty}",
        f"{written}: case 'misspelt': {other}",
    ]


def test_a_query_not_rendered_yet_is_a_problem_where_it_is(tmp_path):
    query = "{{dataset:incidents}}\n| where X > {{LookbackHours}}\n"
    ((_known, (rule,)),) = _loaded(tmp_path, query=query)
    assert rule.query == ""
    path = tmp_path / "queries" / "open-incidents.kql"
    said = "{{dataset:incidents}} is not an input: render the query in test mode first"
    assert rule.problems == [f"{path}:1:1: {said}"]


def test_two_queries_of_one_name_and_groups_by_tables(tmp_path):
    first = _kql(tmp_path, "a/q.kql", "SigninLogs")
    second = _kql(tmp_path, "b/q.kql", "DeviceTvmSoftwareInventory")
    tests = tmp_path / "tests"
    tests.mkdir()
    groups = kql_tests.load(kql_tests.find([first, second]), tests, {})
    assert [len(suite) for _known, suite in groups] == [1, 1]
    assert "another query is named q too" in groups[0][1][0].problems[0]


def test_fill_leaves_a_placeholder_it_has_no_value_for():
    assert kql_tests.fill("{{ A }} and {{B}}", {"A": "1"}) == "1 and {{B}}"
