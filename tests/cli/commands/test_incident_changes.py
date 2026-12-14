import json

import pytest

from fakes.incidents import Queue, incident
from fakes.tenant import run, usage_error
from libre_devops_helpers.core.errors import ApiError, ConfigError, InputError, NotFoundError

ASSIGN = ["xdr", "incidents", "assign"]
DENIED = (403, {"error": {"code": "Forbidden", "message": "no"}})


def table(result) -> list[list[str]]:
    """The rows of a command's CSV: what it would change, or did."""
    return [line.split(",") for line in result.stdout.splitlines()[1:]]


def test_without_write_assign_only_says_what_it_would_change(config_file):
    queue = Queue(incident(1), incident(2, assignedTo="Ana@example.com"))
    result = run(config_file, queue, [*ASSIGN, "1", "2", "--to", "ana@example.com", "-o", "csv"])
    assert result.exit_code == 3, result.output
    assert result.stdout.splitlines()[0] == "ID,TITLE,CHANGE,FROM,TO,RESULT"
    assert table(result) == [
        ["1", "Incident 1", "assigned_to", "-", "ana@example.com", "to change"],
        ["2", "Incident 2", "-", "-", "-", "as asked already"],
    ]
    assert queue.sent == []
    assert "1 incident(s) to change, 1 as asked already (--write makes the changes)" in (
        result.stderr
    )


def test_write_makes_the_changes_and_a_second_run_makes_none(config_file):
    queue = Queue(incident(1), incident(2, assignedTo="Ana@example.com"))
    args = [*ASSIGN, "1,2", "--to", "ana@example.com", "--write", "-o", "csv"]
    result = run(config_file, queue, args)
    assert result.exit_code == 0, result.output
    assert [row[-1] for row in table(result)] == ["changed", "as asked already"]
    assert queue.sent == [("PATCH", "1", {"assignedTo": "ana@example.com"})]
    assert "changed 1 incident(s); 1 as asked already" in result.stderr
    again = run(config_file, queue, args)
    assert again.exit_code == 0, again.output
    assert [row[-1] for row in table(again)] == ["as asked already", "as asked already"]
    assert len(queue.sent) == 1
    assert "changed 0 incident(s); 2 as asked already" in again.stderr


def test_an_incident_is_read_once_and_without_its_alerts(config_file):
    queue = Queue(incident(1))
    result = run(config_file, queue, [*ASSIGN, "1", "1", "--nobody"])
    assert result.exit_code == 0, result.output
    assert len(queue.read) == 1
    assert "expand" not in queue.read[0]


def test_an_incident_named_two_ways_is_changed_once(config_file):
    queue = Queue(incident(7))
    args = ["xdr", "incidents", "comment", "7", "007", "-m", "seen it", "--write", "-o", "csv"]
    result = run(config_file, queue, args)
    assert result.exit_code == 0, result.output
    assert table(result) == [["7", "Incident 7", "comment", "-", "seen it", "changed"]]
    assert [(method, number) for method, number, _body in queue.sent] == [("POST", "7")]


@pytest.mark.parametrize(
    "command",
    [
        ["assign", "--to", "ana@example.com"],
        ["assign", "--me"],
        ["status", "--to", "in-progress"],
        ["classify", "--as", "true-positive", "--determination", "malware"],
        ["close", "--as", "false-positive", "--determination", "other", "--comment", "noise"],
        ["comment", "--message", "seen it"],
        ["tag", "--add", "vip", "--remove", "old"],
    ],
    ids=["assign", "assign to me", "status", "classify", "close", "comment", "tag"],
)
def test_every_command_only_says_what_it_would_change_until_given_write(config_file, command):
    queue = Queue(incident(1, customTags=["old"]))
    dry = run(config_file, queue, ["xdr", "incidents", *command, "1", "-o", "csv"])
    assert dry.exit_code == 3, dry.output
    assert {row[-1] for row in table(dry)} == {"to change"}
    assert "(--write makes the changes)" in dry.stderr
    assert queue.sent == []
    written = run(config_file, queue, ["xdr", "incidents", *command, "1", "--write", "-o", "csv"])
    assert written.exit_code == 0, written.output
    assert {row[-1] for row in table(written)} == {"changed"}
    assert len(queue.sent) == 1
    again = run(config_file, queue, ["xdr", "incidents", *command, "1", "--write", "-o", "csv"])
    assert again.exit_code == 0, again.output
    assert {row[-1] for row in table(again)} == {"as asked already"}
    assert len(queue.sent) == 1


def test_assign_to_me_asks_graph_who_that_is(config_file):
    queue = Queue(incident(1), me="sam@example.com")
    result = run(config_file, queue, [*ASSIGN, "1", "--me", "--write"])
    assert result.exit_code == 0, result.output
    assert queue.sent == [("PATCH", "1", {"assignedTo": "sam@example.com"})]


def test_an_app_cannot_assign_to_itself(config_file):
    queue = Queue(incident(1), me=None)
    result = run(config_file, queue, [*ASSIGN, "1", "--me", "--write"])
    assert isinstance(result.exception, ConfigError)
    assert result.exception.hint == "name the owner with --to"
    assert queue.sent == []


def test_assign_to_nobody_takes_the_owner_away(config_file):
    queue = Queue(incident(1, assignedTo="ana@example.com"), incident(2))
    result = run(config_file, queue, [*ASSIGN, "1", "2", "--nobody", "--write", "-o", "csv"])
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["1", "Incident 1", "assigned_to", "ana@example.com", "-", "changed"],
        ["2", "Incident 2", "-", "-", "-", "as asked already"],
    ]
    assert queue.sent == [("PATCH", "1", {"assignedTo": None})]


@pytest.mark.parametrize(
    "options",
    [[], ["--to", "ana@example.com", "--me"], ["--me", "--nobody"]],
    ids=["none", "to and me", "me and nobody"],
)
def test_assign_takes_exactly_one_owner(config_file, options):
    queue = Queue(incident(1))
    result = run(config_file, queue, [*ASSIGN, "1", *options, "--write"])
    assert result.exit_code == 2
    assert "give one of --to, --me or --nobody" in usage_error(result)
    assert queue.sent == []


def test_assign_to_an_empty_name_is_not_assigning_to_nobody(config_file):
    queue = Queue(incident(1, assignedTo="ana@example.com"))
    result = run(config_file, queue, [*ASSIGN, "1", "--to", " ", "--write"])
    assert result.exit_code == 2
    assert "name the owner, or use --nobody" in usage_error(result)
    assert queue.sent == []


def test_status_moves_incidents_and_reopens_a_resolved_one(config_file):
    queue = Queue(incident(1), incident(2, status="resolved"), incident(3, status="inProgress"))
    args = ["xdr", "incidents", "status", "1", "2", "3", "--to", "in-progress", "--write"]
    result = run(config_file, queue, [*args, "-o", "csv"])
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["1", "Incident 1", "status", "active", "inProgress", "changed"],
        ["2", "Incident 2", "status", "resolved", "inProgress", "changed"],
        ["3", "Incident 3", "-", "-", "-", "as asked already"],
    ]
    assert queue.sent == [
        ("PATCH", "1", {"status": "inProgress"}),
        ("PATCH", "2", {"status": "inProgress"}),
    ]


def test_status_does_not_resolve_incidents(config_file):
    queue = Queue(incident(1))
    result = run(config_file, queue, ["xdr", "incidents", "status", "1", "--to", "resolved"])
    assert result.exit_code == 2
    assert "use close to resolve incidents" in usage_error(result)
    unknown = run(config_file, queue, ["xdr", "incidents", "status", "1", "--to", "redirected"])
    assert isinstance(unknown.exception, InputError)
    assert unknown.exception.hint == "use one of active, in-progress, resolved"
    missing = run(config_file, queue, ["xdr", "incidents", "status", "1"])
    assert missing.exit_code == 2
    assert queue.read == []


def test_classify_says_what_incidents_were(config_file):
    queue = Queue(incident(1), incident(2, classification="truePositive", determination="malware"))
    args = ["xdr", "incidents", "classify", "1", "2", "--as", "true-positive"]
    result = run(config_file, queue, [*args, "--determination", "phishing", "--write", "-o", "csv"])
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["1", "Incident 1", "classification", "unknown", "truePositive", "changed"],
        ["1", "Incident 1", "determination", "unknown", "phishing", "changed"],
        ["2", "Incident 2", "determination", "malware", "phishing", "changed"],
    ]
    both = {"classification": "truePositive", "determination": "phishing"}
    assert queue.sent == [("PATCH", "1", both), ("PATCH", "2", both)]


def test_classify_as_not_set_takes_the_classification_away(config_file):
    queue = Queue(incident(1, classification="falsePositive", determination="other"))
    result = run(
        config_file, queue, ["xdr", "incidents", "classify", "1", "--as", "not-set", "--write"]
    )
    assert result.exit_code == 0, result.output
    assert queue.sent == [("PATCH", "1", {"classification": "unknown", "determination": "unknown"})]


def test_a_classification_without_a_determination_of_its_own_reads_nothing(config_file):
    queue = Queue(incident(1))
    args = ["xdr", "incidents", "classify", "1", "--write", "--as"]
    alone = run(config_file, queue, [*args, "false-positive"])
    assert isinstance(alone.exception, InputError)
    assert alone.exception.hint == (
        "false-positive takes one of not-malicious, not-enough-data-to-validate, other"
    )
    wrong = run(config_file, queue, [*args, "false-positive", "--determination", "malware"])
    assert "'malware' is not a determination of false-positive" in str(wrong.exception)
    unknown = run(config_file, queue, [*args, "benign", "--determination", "other"])
    assert "unknown classification 'benign'" in str(unknown.exception)
    assert (queue.read, queue.sent) == ([], [])


def test_close_resolves_incidents_with_what_they_were_and_why(config_file):
    closed = incident(
        2,
        status="resolved",
        classification="informationalExpectedActivity",
        determination="securityTesting",
        resolvingComment="the red team",
    )
    queue = Queue(incident(1), closed)
    args = ["xdr", "incidents", "close", "1", "2", "--as", "informational"]
    args += ["--determination", "security-testing", "--comment", "the red team"]
    dry = run(config_file, queue, [*args, "-o", "csv"])
    assert dry.exit_code == 3, dry.output
    informational = "informationalExpectedActivity"
    assert table(dry) == [
        ["1", "Incident 1", "status", "active", "resolved", "to change"],
        ["1", "Incident 1", "classification", "unknown", informational, "to change"],
        ["1", "Incident 1", "determination", "unknown", "securityTesting", "to change"],
        ["1", "Incident 1", "resolving_comment", "-", "the red team", "to change"],
        ["2", "Incident 2", "-", "-", "-", "as asked already"],
    ]
    assert queue.sent == []
    result = run(config_file, queue, [*args, "--write"])
    assert result.exit_code == 0, result.output
    assert queue.sent == [
        (
            "PATCH",
            "1",
            {
                "status": "resolved",
                "classification": "informationalExpectedActivity",
                "determination": "securityTesting",
                "resolvingComment": "the red team",
            },
        )
    ]


def test_close_without_a_comment_leaves_the_reason_alone(config_file):
    queue = Queue(incident(1, resolvingComment="an older note"))
    args = ["xdr", "incidents", "close", "1", "--as", "false-positive"]
    result = run(config_file, queue, [*args, "--determination", "not-malicious", "--write"])
    assert result.exit_code == 0, result.output
    assert queue.sent == [
        (
            "PATCH",
            "1",
            {
                "status": "resolved",
                "classification": "falsePositive",
                "determination": "notMalicious",
            },
        )
    ]


def test_close_needs_a_classification(config_file):
    queue = Queue(incident(1))
    result = run(config_file, queue, ["xdr", "incidents", "close", "1", "--as", "not-set"])
    assert result.exit_code == 2
    assert "closing an incident records what it was" in usage_error(result)
    missing = run(config_file, queue, ["xdr", "incidents", "close", "1"])
    assert missing.exit_code == 2
    args = ["xdr", "incidents", "close", "1", "--as", "true-positive"]
    empty = run(config_file, queue, [*args, "--determination", "malware", "--comment", " "])
    assert "the reason an incident was resolved cannot be empty" in str(empty.exception)
    assert (queue.read, queue.sent) == ([], [])


def test_comment_adds_one_and_does_not_say_it_twice(config_file):
    queue = Queue(incident(1), incident(2, comments=[{"comment": "seen it"}]))
    args = ["xdr", "incidents", "comment", "1", "2", "-m", "seen it", "--write", "-o", "csv"]
    result = run(config_file, queue, args)
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["1", "Incident 1", "comment", "-", "seen it", "changed"],
        ["2", "Incident 2", "-", "-", "-", "as asked already"],
    ]
    said = {"@odata.type": "microsoft.graph.security.alertComment", "comment": "seen it"}
    assert queue.sent == [("POST", "1", said)]
    again = run(config_file, queue, args)
    assert again.exit_code == 0, again.output
    assert len(queue.sent) == 1


def test_comment_needs_something_to_say(config_file):
    queue = Queue(incident(1))
    missing = run(config_file, queue, ["xdr", "incidents", "comment", "1"])
    assert missing.exit_code == 2
    empty = run(config_file, queue, ["xdr", "incidents", "comment", "1", "--message", " "])
    assert "a comment cannot be empty" in str(empty.exception)
    assert (queue.read, queue.sent) == ([], [])


def test_tag_adds_and_removes_among_the_tags_people_gave(config_file):
    queue = Queue(
        incident(1, customTags=["pci", "old"], systemTags=["Ransomware"]),
        incident(2, customTags=["vip"]),
    )
    args = ["xdr", "incidents", "tag", "1", "2", "--add", "vip", "--remove", "old"]
    result = run(config_file, queue, [*args, "--write", "-o", "tsv"])
    assert result.exit_code == 0, result.output
    assert [line.split("\t") for line in result.stdout.splitlines()] == [
        ["1", "Incident 1", "tags", "pci, old", "pci, vip", "changed"],
        ["2", "Incident 2", "-", "-", "-", "as asked already"],
    ]
    assert queue.sent == [("PATCH", "1", {"customTags": ["pci", "vip"]})]


def test_tag_needs_a_tag(config_file):
    queue = Queue(incident(1))
    none = run(config_file, queue, ["xdr", "incidents", "tag", "1"])
    assert "nothing to change" in str(none.exception)
    both = run(config_file, queue, ["xdr", "incidents", "tag", "1", "--add", "a", "--remove", "a"])
    assert "a tag cannot be both added and removed: a" in str(both.exception)
    assert (queue.read, queue.sent) == ([], [])


def test_the_last_tag_taken_away_leaves_none(config_file):
    queue = Queue(incident(1, customTags=["old"]))
    result = run(
        config_file, queue, ["xdr", "incidents", "tag", "1", "--remove", "old", "-o", "csv"]
    )
    assert table(result) == [["1", "Incident 1", "tags", "old", "-", "to change"]]


def test_incidents_come_from_stdin_and_from_a_file(config_file, tmp_path):
    queue = Queue(incident(1), incident(2), incident(3))
    piped = run(config_file, queue, [*ASSIGN, "-", "--nobody", "-o", "csv"], stdin="1\n2\n")
    assert [row[0] for row in table(piped)] == ["1", "2"]
    listed = tmp_path / "incidents.csv"
    listed.write_text("id,owner\n3,ana\n2,sam\n", encoding="utf-8")
    chosen = ["-f", str(listed), "--column", "id", "--where", "owner=ana"]
    filed = run(config_file, queue, [*ASSIGN, *chosen, "--nobody", "-o", "csv"])
    assert [row[0] for row in table(filed)] == ["3"]
    none = run(config_file, queue, [*ASSIGN, "--nobody"])
    assert none.exit_code != 0
    assert queue.sent == []


def test_an_incident_that_cannot_be_read_stops_the_run_with_nothing_changed(config_file):
    queue = Queue(incident(1))
    missing = run(config_file, queue, [*ASSIGN, "1", "404", "--to", "ana@example.com", "--write"])
    assert isinstance(missing.exception, NotFoundError)
    assert "no incident 404" in str(missing.exception)
    wrong = run(config_file, queue, [*ASSIGN, "1", "INC-7", "--to", "ana@example.com", "--write"])
    assert isinstance(wrong.exception, InputError)
    assert "'INC-7' is not an incident id" in str(wrong.exception)
    assert queue.sent == []


def test_more_incidents_than_one_run_changes_are_refused(config_file):
    queue = Queue(incident(1), incident(2), incident(3, assignedTo="ana@example.com"))
    args = [*ASSIGN, "1", "2", "3", "--to", "ana@example.com", "--max-changes", "1"]
    dry = run(config_file, queue, args)
    assert dry.exit_code == 3, dry.output
    assert "more than one run changes (1)" in dry.stderr
    refused = run(config_file, queue, [*args, "--write"])
    assert isinstance(refused.exception, InputError)
    assert "2 incidents would change, and the most in one run is 1" in str(refused.exception)
    assert queue.sent == []
    raised = run(config_file, queue, [*args[:-1], "2", "--write"])
    assert raised.exit_code == 0, raised.output
    assert len(queue.sent) == 2
    assert "more than one run" not in raised.stderr
    zero = run(config_file, queue, [*args[:-1], "0"])
    assert zero.exit_code == 2


def test_a_change_that_fails_stops_the_rest_and_says_where_it_got_to(config_file):
    queue = Queue(incident(1), incident(2), incident(3), refuse={"2": DENIED})
    args = [*ASSIGN, "1", "2", "3", "--to", "ana@example.com", "--write", "-o", "csv"]
    result = run(config_file, queue, args)
    assert [row[-1] for row in table(result)] == ["changed", "failed", "not attempted"]
    assert isinstance(result.exception, ApiError)
    assert "SecurityIncident.ReadWrite.All" in (result.exception.hint or "")
    assert [number for _method, number, _body in queue.sent] == ["1", "2"]
    assert "changed 1 incident(s); 0 as asked already" in result.stderr


def test_an_incident_merged_into_another_is_left_alone_and_said(config_file):
    queue = Queue(incident(1, status="redirected", redirectIncidentId="9"), incident(2))
    args = [*ASSIGN, "1", "2", "--to", "ana@example.com", "--write", "-o", "csv"]
    result = run(config_file, queue, args)
    assert result.exit_code == 3, result.output
    assert table(result) == [
        ["1", "Incident 1", "-", "-", "-", "merged into 9"],
        ["2", "Incident 2", "assigned_to", "-", "ana@example.com", "changed"],
    ]
    assert "incident 1 was merged into 9: left alone" in result.stderr
    assert queue.sent == [("PATCH", "2", {"assignedTo": "ana@example.com"})]


def test_json_says_each_incident_its_result_and_its_changes(config_file):
    queue = Queue(incident(1, customTags=["old"]), incident(2, customTags=["vip"]))
    args = ["xdr", "incidents", "tag", "1", "2", "--add", "vip", "-o", "json"]
    result = run(config_file, queue, args)
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout) == [
        {
            "id": "1",
            "title": "Incident 1",
            "result": "to change",
            "changes": [{"field": "tags", "from": ["old"], "to": ["old", "vip"]}],
        },
        {"id": "2", "title": "Incident 2", "result": "as asked already", "changes": []},
    ]
    owner = run(config_file, queue, [*ASSIGN, "1", "--to", "ana@example.com", "-o", "json"])
    assert json.loads(owner.stdout)[0]["changes"] == [
        {"field": "assigned_to", "from": None, "to": "ana@example.com"}
    ]


def test_the_table_shows_the_result_of_each_change(config_file):
    queue = Queue(incident(1))
    result = run(config_file, queue, [*ASSIGN, "1", "--to", "ana@example.com"])
    assert result.exit_code == 3, result.output
    for shown in ("RESULT", "assigned_to", "ana@example.com", "to change"):
        assert shown in result.stdout
