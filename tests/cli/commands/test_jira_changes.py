import json

import pytest

from fakes.atlassian import ENV, FakeSite, document
from fakes.tenant import run, usage_error
from libre_devops_helpers.atlassian.jira import WRITE_HINT
from libre_devops_helpers.core.errors import (
    AmbiguousError,
    ApiError,
    AuthError,
    InputError,
    NotFoundError,
)

ASSIGN = ["jira", "assign"]
DENIED = (403, {"errorMessages": ["You do not have permission to edit issues."]})


def jira(config_file, site, *args, stdin=None):
    return run(config_file, site, ["jira", *args], environ=ENV, stdin=stdin)


def table(result) -> list[list[str]]:
    """The rows of a command's CSV: what it would change, or did."""
    return [line.split(",") for line in result.stdout.splitlines()[1:]]


def test_without_write_assign_only_says_what_it_would_change(config_file):
    site = FakeSite()
    result = jira(config_file, site, "assign", "OPS-1", "ops-2", "--to", "ana", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert result.stdout.splitlines()[0] == "KEY,SUMMARY,CHANGE,FROM,TO,RESULT"
    assert table(result) == [
        ["OPS-1", "Patch web01", "-", "-", "-", "as asked already"],
        ["OPS-2", "Rotate keys", "assignee", "-", "Ana", "to change"],
    ]
    assert site.sent == []
    assert "1 issue(s) to change, 1 as asked already (--write makes the changes)" in result.stderr


def test_write_makes_the_changes_and_a_second_run_makes_none(config_file):
    site = FakeSite()
    args = ["assign", "OPS-1,OPS-2", "--to", "ana@example.com", "--write", "-o", "csv"]
    result = jira(config_file, site, *args)
    assert result.exit_code == 0, result.output
    assert [row[-1] for row in table(result)] == ["as asked already", "changed"]
    assert site.sent == [("PUT", "/issue/OPS-2/assignee", {"accountId": "acc1"})]
    assert "changed 1 issue(s); 1 as asked already" in result.stderr
    again = jira(config_file, site, *args)
    assert again.exit_code == 0, again.output
    assert [row[-1] for row in table(again)] == ["as asked already", "as asked already"]
    assert len(site.sent) == 1
    assert "changed 0 issue(s); 2 as asked already" in again.stderr


@pytest.mark.parametrize(
    "command",
    [
        ["assign", "--to", "ben@example.com"],
        ["assign", "--me"],
        ["assign", "--nobody"],
        ["transition", "--to", "in progress"],
        ["label", "--add", "vip", "--remove", "linux"],
        ["comment", "--message", "Patched tonight"],
    ],
    ids=["assign", "assign to me", "assign to nobody", "transition", "label", "comment"],
)
def test_every_command_only_says_what_it_would_change_until_given_write(config_file, command):
    site = FakeSite()
    if "--me" in command:
        # OPS-3 is Ana's, and Ana is who the token is for: free it, to be given to her.
        site.issues[2]["fields"]["assignee"] = None
    dry = jira(config_file, site, *command, "OPS-3", "-o", "csv")
    assert dry.exit_code == 3, dry.output
    assert {row[-1] for row in table(dry)} == {"to change"}
    assert "(--write makes the changes)" in dry.stderr
    assert site.sent == []
    written = jira(config_file, site, *command, "OPS-3", "--write", "-o", "csv")
    assert written.exit_code == 0, written.output
    assert {row[-1] for row in table(written)} == {"changed"}
    assert len(site.sent) == 1
    again = jira(config_file, site, *command, "OPS-3", "--write", "-o", "csv")
    assert again.exit_code == 0, again.output
    assert {row[-1] for row in table(again)} == {"as asked already"}
    assert len(site.sent) == 1


def test_assign_finds_the_person_among_those_the_project_can_give_issues_to(config_file):
    site = FakeSite()
    result = jira(config_file, site, "assign", "OPS-1", "--to", "bea", "--write", "-o", "csv")
    assert result.exit_code == 0, result.output
    assert table(result) == [["OPS-1", "Patch web01", "assignee", "Ana", "Bea Black", "changed"]]
    assert site.sent == [("PUT", "/issue/OPS-1/assignee", {"accountId": "acc3"})]
    several = jira(config_file, site, "assign", "OPS-1", "--to", "be", "--write")
    assert isinstance(several.exception, AmbiguousError)
    assert several.exception.hint == "give more of the name, or the email: Ben Brown, Bea Black"
    gone = jira(config_file, site, "assign", "OPS-1", "--to", "cal", "--write")
    assert isinstance(gone.exception, NotFoundError)
    assert len(site.sent) == 1


def test_assign_to_me_and_to_nobody(config_file):
    site = FakeSite()
    mine = jira(config_file, site, "assign", "OPS-2", "--me", "--write", "-o", "csv")
    assert table(mine) == [["OPS-2", "Rotate keys", "assignee", "-", "Ana", "changed"]]
    nobodys = jira(config_file, site, "assign", "OPS-2", "--nobody", "--write", "-o", "csv")
    assert table(nobodys) == [["OPS-2", "Rotate keys", "assignee", "Ana", "-", "changed"]]
    assert [body for _method, _path, body in site.sent] == [
        {"accountId": "acc1"},
        {"accountId": None},
    ]


@pytest.mark.parametrize(
    "options",
    [[], ["--to", "ana", "--me"], ["--me", "--nobody"], ["--to", "ana", "--nobody"]],
    ids=["none", "a name and me", "me and nobody", "a name and nobody"],
)
def test_assign_takes_exactly_one_person(config_file, options):
    site = FakeSite()
    result = jira(config_file, site, "assign", "OPS-1", *options)
    assert result.exit_code == 2
    assert "give one of --to, --me or --nobody" in usage_error(result)
    assert site.requests == []


def test_assign_to_an_empty_name_is_not_assigning_to_nobody(config_file):
    site = FakeSite()
    result = jira(config_file, site, "assign", "OPS-1", "--to", " ", "--write")
    assert result.exit_code == 2
    assert "name the person, or use --nobody" in usage_error(result)
    assert site.requests == []


def test_transition_moves_issues_and_leaves_those_already_there(config_file):
    site = FakeSite()
    args = ["transition", "OPS-1", "OPS-2", "--to", "In Progress", "--write", "-o", "csv"]
    result = jira(config_file, site, *args)
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["OPS-1", "Patch web01", "status", "To Do", "In Progress", "changed"],
        ["OPS-2", "Rotate keys", "-", "-", "-", "as asked already"],
    ]
    assert site.sent == [("POST", "/issue/OPS-1/transitions", {"transition": {"id": "11"}})]


def test_a_status_an_issue_cannot_reach_stops_the_run_with_nothing_changed(config_file):
    site = FakeSite()
    result = jira(config_file, site, "transition", "OPS-2", "OPS-1", "--to", "In Review", "--write")
    assert isinstance(result.exception, InputError)
    assert str(result.exception) == "OPS-2 cannot go from In Progress to In Review"
    assert result.exception.hint == (
        "from there it can go to: To Do (by Stop), Done (by Resolve), Done (by Won't do)"
    )
    assert site.sent == []


def test_several_transitions_to_a_status_take_the_one_named(config_file):
    site = FakeSite()
    unsure = jira(config_file, site, "transition", "OPS-2", "--to", "Done", "--write")
    assert isinstance(unsure.exception, AmbiguousError)
    assert unsure.exception.hint == "say which to take: Resolve, Won't do"
    assert site.sent == []
    args = ["transition", "OPS-2", "--to", "done", "--via", "won't do", "--write", "-o", "csv"]
    named = jira(config_file, site, *args)
    assert named.exit_code == 0, named.output
    assert table(named) == [["OPS-2", "Rotate keys", "status", "In Progress", "Done", "changed"]]
    assert site.sent == [("POST", "/issue/OPS-2/transitions", {"transition": {"id": "32"}})]


def test_a_transition_whose_screen_wants_a_field_is_refused(config_file):
    site = FakeSite()
    site.issues[0]["fields"]["status"] = {"name": "Done", "statusCategory": {"name": "Done"}}
    result = jira(config_file, site, "transition", "OPS-1", "--to", "To Do", "--write")
    assert isinstance(result.exception, InputError)
    assert str(result.exception) == "OPS-1: Reopen will not go without Reason"
    assert site.sent == []


def test_transition_needs_a_status(config_file):
    site = FakeSite()
    assert jira(config_file, site, "transition", "OPS-1").exit_code == 2
    empty = jira(config_file, site, "transition", "OPS-1", "--to", " ")
    assert isinstance(empty.exception, InputError)
    assert str(empty.exception) == "a status cannot be empty"
    assert site.requests == []


def test_label_adds_and_removes_each_label_on_its_own(config_file):
    site = FakeSite()
    args = ["label", "OPS-1", "--add", "vip", "--add", "linux", "--remove", "old", "-o", "csv"]
    result = jira(config_file, site, *args, "--write")
    assert result.exit_code == 0, result.output
    # The issue, then its labels from "linux" to "linux, vip" (quoted for its comma).
    assert result.stdout.splitlines()[1] == 'OPS-1,Patch web01,labels,linux,"linux, vip",changed'
    assert site.sent == [("PUT", "/issue/OPS-1", {"update": {"labels": [{"add": "vip"}]}})]
    taken = jira(
        config_file, site, "label", "OPS-1", "--remove", "linux", "--remove", "vip", "--write"
    )
    assert taken.exit_code == 0, taken.output
    assert site.sent[-1] == (
        "PUT",
        "/issue/OPS-1",
        {"update": {"labels": [{"remove": "linux"}, {"remove": "vip"}]}},
    )
    assert site.issues[0]["fields"]["labels"] == []


def test_label_needs_a_label_of_one_word(config_file):
    site = FakeSite()
    none = jira(config_file, site, "label", "OPS-1", "--write")
    assert isinstance(none.exception, InputError)
    assert str(none.exception) == "nothing to change"
    spaced = jira(config_file, site, "label", "OPS-1", "--add", "needs review", "--write")
    assert isinstance(spaced.exception, InputError)
    assert "a label has no spaces in it" in str(spaced.exception)
    assert site.requests == []


def test_comment_adds_plain_text_and_does_not_say_it_twice(config_file):
    site = FakeSite()
    args = ["comment", "OPS-1", "OPS-2", "-m", "Seen it", "--write", "-o", "csv"]
    result = jira(config_file, site, *args)
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["OPS-1", "Patch web01", "-", "-", "-", "as asked already"],
        ["OPS-2", "Rotate keys", "comment", "-", "Seen it", "changed"],
    ]
    assert site.sent == [("POST", "/issue/OPS-2/comment", {"body": document("Seen it")})]
    lines = jira(config_file, site, "comment", "OPS-3", "-m", " Patched.\n\n Rebooted. ", "--write")
    assert lines.exit_code == 0, lines.output
    assert site.sent[-1][2] == {"body": document("Patched.", "Rebooted.")}
    again = jira(config_file, site, "comment", "OPS-3", "-m", "Patched.\nRebooted.", "--write")
    assert again.exit_code == 0, again.output
    assert len(site.sent) == 2


def test_comment_needs_something_to_say(config_file):
    site = FakeSite()
    assert jira(config_file, site, "comment", "OPS-1").exit_code == 2
    empty = jira(config_file, site, "comment", "OPS-1", "-m", " \n ", "--write")
    assert isinstance(empty.exception, InputError)
    assert str(empty.exception) == "a comment cannot be empty"
    assert site.requests == []


def test_issues_come_from_stdin_and_from_a_file(config_file, tmp_path):
    site = FakeSite()
    piped = jira(config_file, site, "assign", "-", "--nobody", "-o", "csv", stdin="OPS-1\nOPS-3\n")
    assert [row[0] for row in table(piped)] == ["OPS-1", "OPS-3"]
    listed = tmp_path / "issues.csv"
    listed.write_text("key,team\nOPS-4,web\nOPS-5,keys\n", encoding="utf-8")
    chosen = ["-f", str(listed), "--column", "key", "--where", "team=web"]
    filed = jira(config_file, site, "assign", *chosen, "--nobody", "-o", "csv")
    assert [row[0] for row in table(filed)] == ["OPS-4"]
    none = jira(config_file, site, "assign", "--nobody")
    assert isinstance(none.exception, InputError)
    assert str(none.exception) == "no issues given"
    assert site.sent == []


def test_an_issue_named_twice_or_by_the_key_it_had_is_changed_once(config_file):
    site = FakeSite()
    args = ["comment", "OPS-1", "ops-1", "OLD-1", "-m", "Hello", "--write", "-o", "csv"]
    result = jira(config_file, site, *args)
    assert result.exit_code == 0, result.output
    assert table(result) == [["OPS-1", "Patch web01", "comment", "-", "Hello", "changed"]]
    assert [path for _method, path, _body in site.sent] == ["/issue/OPS-1/comment"]


def test_an_issue_that_cannot_be_read_stops_the_run_with_nothing_changed(config_file):
    site = FakeSite()
    missing = jira(config_file, site, "label", "OPS-1", "OPS-99", "--add", "vip", "--write")
    assert isinstance(missing.exception, ApiError)
    assert "Issue does not exist" in str(missing.exception)
    wrong = jira(config_file, site, "label", "OPS-1", "7", "--add", "vip", "--write")
    assert isinstance(wrong.exception, InputError)
    assert "'7' is not an issue key" in str(wrong.exception)
    assert site.sent == []


def test_more_issues_than_one_run_changes_are_refused(config_file):
    site = FakeSite()
    args = [
        "label",
        "OPS-1",
        "OPS-2",
        "OPS-3",
        "--add",
        "linux",
        "--add",
        "vip",
        "--max-changes",
        "2",
    ]
    dry = jira(config_file, site, *args)
    assert dry.exit_code == 3, dry.output
    assert "more than one run changes (2)" in dry.stderr
    refused = jira(config_file, site, *args, "--write")
    assert isinstance(refused.exception, InputError)
    assert "3 issues would change, and the most in one run is 2" in str(refused.exception)
    assert site.sent == []
    raised = jira(config_file, site, *args[:-1], "3", "--write")
    assert raised.exit_code == 0, raised.output
    assert len(site.sent) == 3
    assert "more than one run" not in raised.stderr
    assert jira(config_file, site, *args[:-1], "0").exit_code == 2


def test_a_change_that_fails_stops_the_rest_and_says_where_it_got_to(config_file):
    site = FakeSite()
    site.refuse["OPS-2"] = DENIED
    args = ["label", "OPS-1", "OPS-2", "OPS-3", "--add", "vip", "--write", "-o", "csv"]
    result = jira(config_file, site, *args)
    assert [row[-1] for row in table(result)] == ["changed", "failed", "not attempted"]
    assert isinstance(result.exception, ApiError)
    assert result.exception.hint == WRITE_HINT
    assert [path for _method, path, _body in site.sent] == ["/issue/OPS-1", "/issue/OPS-2"]
    assert "changed 1 issue(s); 0 as asked already" in result.stderr


def test_json_says_each_issue_its_result_and_its_changes(config_file):
    site = FakeSite()
    result = jira(
        config_file,
        site,
        "label",
        "OPS-1",
        "OPS-2",
        "--remove",
        "linux",
        "--add",
        "vip",
        "-o",
        "json",
    )
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout)[0] == {
        "key": "OPS-1",
        "summary": "Patch web01",
        "result": "to change",
        "changes": [{"field": "labels", "from": ["linux"], "to": ["vip"]}],
    }
    same = jira(config_file, site, "assign", "OPS-1", "OPS-2", "--to", "ana", "-o", "json")
    assert json.loads(same.stdout) == [
        {"key": "OPS-1", "summary": "Patch web01", "result": "as asked already", "changes": []},
        {
            "key": "OPS-2",
            "summary": "Rotate keys",
            "result": "to change",
            "changes": [{"field": "assignee", "from": None, "to": "Ana"}],
        },
    ]


def test_the_table_shows_the_result_of_each_change(config_file):
    site = FakeSite()
    result = jira(config_file, site, "transition", "OPS-1", "--to", "In Review")
    assert result.exit_code == 3, result.output
    for shown in ("RESULT", "status", "To Do", "In Review", "to change"):
        assert shown in result.stdout


def test_a_change_needs_the_token_a_read_does(config_file):
    site = FakeSite()
    result = run(
        config_file,
        site,
        ["jira", "comment", "OPS-1", "-m", "Hello", "--write"],
        environ={**ENV, "JIRA_TOKEN": ""},
    )
    assert isinstance(result.exception, AuthError)
    assert site.requests == []
