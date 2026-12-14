"""``microsoft.incidents.changes``, and the cases it shares with LibreDevOpsHelpers.

``tests/fakes/shared/incident-changes.json`` holds what each case and each run is given,
written by hand, and what the package makes of it, which is recorded from the package and
read through before it is kept:

    LDO_RECORD_INCIDENT_CHANGES=1 just test tests/microsoft/incidents/test_changes.py

Then copy the file to the PowerShell module's ``tests/shared``, where Set-LdoDefenderIncident
is held to it.
"""

import json
import os
from typing import Any

import pytest

from fakes.http import fake_session
from fakes.ids import TENANT
from fakes.incidents import Queue, incident
from fakes.shared_cases import FOLDER, ids
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.microsoft.incidents import Incident, IncidentsClient, changes
from libre_devops_helpers.microsoft.incidents.changes import Asked, Change, Plan

RECORD = FOLDER / "incident-changes.json"
RECORDING = os.environ.get("LDO_RECORD_INCIDENT_CHANGES") == "1"
SHARED = json.loads(RECORD.read_text("utf-8"))
CASES = SHARED["cases"]
RUNS = SHARED["runs"]
# What a case and a run are given. The rest of each is what the package makes of that.
CASE_GIVEN = ("name", "incident", "asked")
RUN_GIVEN = ("name", "incidents", "asked", "write", "limit", "refuse")
REFUSED = (403, {"error": {"code": "Forbidden", "message": "no"}})


def an_incident(number: int = 1, **extra) -> Incident:
    return Incident.from_graph(incident(number, **extra))


def asked_of(given: dict[str, Any]) -> Asked:
    """What a shared case asks, as the package takes it."""
    values = dict(given)
    for tags in ("add_tags", "remove_tags"):
        if tags in values:
            values[tags] = tuple(values[tags])
    return Asked(**values)


def planned(case: dict[str, Any]) -> dict[str, Any]:
    """What the package makes of a case: the plan, or the error and its hint."""
    found = Incident.from_graph({**SHARED["base"], **case["incident"]})
    try:
        made = changes.plan(found, asked_of(case["asked"]))
    except InputError as refused:
        return {"error": str(refused), "hint": refused.hint}
    return {
        "changes": [
            {"field": change.field, "from": change.before, "to": change.after}
            for change in made.changes
        ],
        "body": dict(made.body),
        "comment": made.comment,
        "problem": made.problem,
    }


def ran(run: dict[str, Any]) -> dict[str, Any]:
    """What the package makes of a run: each incident's result, what was sent, and whether
    a failure stopped it; or the error and its hint."""
    records = [{**SHARED["base"], **record} for record in run["incidents"]]
    queue = Queue(*records, refuse=dict.fromkeys(run.get("refuse", ()), REFUSED))
    client = IncidentsClient.create(StaticTokens(), TENANT, session=fake_session(queue)[0])
    asked = asked_of(run["asked"])
    plans = [changes.plan(client.incident(record["id"], alerts=False), asked) for record in records]
    limit = run.get("limit", changes.MAX_CHANGES)
    try:
        outcomes, stopped = changes.carry_out(client, plans, write=run["write"], limit=limit)
    except InputError as refused:
        return {"error": str(refused), "hint": refused.hint, "sent": sent_to(queue)}
    return {
        "results": [
            {"id": outcome.plan.incident.id, "result": outcome.result} for outcome in outcomes
        ],
        "sent": sent_to(queue),
        "stopped": stopped is not None,
    }


def sent_to(queue: Queue) -> list[dict[str, Any]]:
    return [{"method": method, "id": number, "body": body} for method, number, body in queue.sent]


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_a_case_is_planned_as_the_shared_cases_say(case):
    if RECORDING:
        return
    made = planned(case)
    assert made == {key: value for key, value in case.items() if key not in CASE_GIVEN}
    # The order a body's properties are written in is part of it.
    assert list(made.get("body", {})) == list(case.get("body", {}))


@pytest.mark.parametrize("run", RUNS, ids=ids(RUNS))
def test_a_run_goes_as_the_shared_cases_say(run):
    if RECORDING:
        return
    assert ran(run) == {key: value for key, value in run.items() if key not in RUN_GIVEN}


def test_the_shared_file_holds_the_limit_the_statuses_and_the_determinations_of_the_package():
    document = {
        "about": SHARED["about"],
        "version": SHARED["version"],
        "limit": changes.MAX_CHANGES,
        "statuses": list(changes.GIVEN_STATUSES.values()),
        "determinations": {name: list(found) for name, found in changes.DETERMINATIONS.items()},
        "base": SHARED["base"],
        "cases": [{**{key: case[key] for key in CASE_GIVEN}, **planned(case)} for case in CASES],
        "runs": [
            {**{key: run[key] for key in RUN_GIVEN if key in run}, **ran(run)} for run in RUNS
        ],
    }
    if RECORDING:
        RECORD.write_text(json.dumps(document, indent=2, ensure_ascii=True) + "\n", "utf-8")
        return
    assert document == SHARED


def test_each_sort_of_case_and_run_is_among_the_shared_cases():
    if RECORDING:
        return
    made = [set(case) - set(CASE_GIVEN) for case in CASES]
    assert {"changes", "body", "comment", "problem"} in made
    assert {"error", "hint"} in made
    assert any(case.get("problem") for case in CASES)
    assert any(case.get("comment") for case in CASES)
    went = [set(run) - set(RUN_GIVEN) for run in RUNS]
    assert {"results", "sent", "stopped"} in went
    assert {"error", "hint", "sent"} in went
    assert any(run.get("stopped") for run in RUNS)
    results = {result["result"] for run in RUNS for result in run.get("results", ())}
    assert {"to change", "changed", "as asked already", "failed", "not attempted"} <= results


class Recorder:
    """A client that notes the plans it is given, and fails on the incidents it is told to."""

    def __init__(self, *failing: str):
        self.failing = failing
        self.made: list[str] = []

    def change(self, planned: Plan) -> None:
        if planned.incident.id in self.failing:
            raise ApiError("no", status=500)
        self.made.append(planned.incident.id)


def test_a_graph_value_is_typed_with_hyphens():
    assert changes.typed("notEnoughDataToValidate") == "not-enough-data-to-validate"
    assert changes.typed("malware") == "malware"


def test_a_status_is_named_as_people_type_it():
    assert changes.status_named(" In-Progress ") == "inProgress"
    assert changes.status_named("resolved") == "resolved"
    with pytest.raises(InputError, match="unknown status 'redirected'") as caught:
        changes.status_named("redirected")
    assert caught.value.hint == "use one of active, in-progress, resolved"


@pytest.mark.parametrize(
    ("classification", "graph"),
    [
        ("true-positive", "truePositive"),
        ("informational", "informationalExpectedActivity"),
        ("false-positive", "falsePositive"),
    ],
)
def test_every_determination_of_a_classification_is_taken_by_its_typed_name(classification, graph):
    for determination in changes.DETERMINATIONS[graph]:
        typed = changes.typed(determination)
        assert changes.classified(classification, typed) == (graph, determination)


def test_the_determinations_are_those_the_portal_offers():
    assert changes.DETERMINATIONS == {
        "truePositive": (
            "multiStagedAttack",
            "maliciousUserActivity",
            "compromisedAccount",
            "malware",
            "phishing",
            "unwantedSoftware",
            "other",
        ),
        "informationalExpectedActivity": (
            "securityTesting",
            "lineOfBusinessApplication",
            "confirmedActivity",
            "other",
        ),
        "falsePositive": ("notMalicious", "notEnoughDataToValidate", "other"),
    }


def test_a_classification_is_read_whatever_its_case_and_spacing():
    assert changes.classified(" True-Positive ", " Malware ") == ("truePositive", "malware")


def test_not_set_takes_a_classification_away_and_takes_no_determination():
    assert changes.classified("not-set", None) == ("unknown", "unknown")
    with pytest.raises(InputError, match="not-set takes no determination"):
        changes.classified("not-set", "other")


def test_a_classification_that_is_not_one_names_those_that_are():
    with pytest.raises(InputError, match="unknown classification 'benign'") as caught:
        changes.classified("benign", "other")
    assert caught.value.hint == "use one of true-positive, informational, false-positive, not-set"


def test_a_classification_needs_a_determination_of_its_own():
    with pytest.raises(InputError, match="needs its determination") as caught:
        changes.classified("false-positive", None)
    assert caught.value.hint == (
        "false-positive takes one of not-malicious, not-enough-data-to-validate, other"
    )
    with pytest.raises(InputError, match="'malware' is not a determination of false-positive"):
        changes.classified("false-positive", "malware")


def test_asking_for_nothing_is_refused():
    with pytest.raises(InputError, match="nothing to change"):
        changes.check(Asked())


def test_what_is_asked_is_trimmed():
    asked = Asked(
        assigned_to=" ana@example.com ",
        status="resolved",
        resolving_comment=" a test \n",
        add_tags=(" pci ", "pci", "vip"),
        remove_tags=(" old ",),
        comment=" seen it ",
    )
    assert changes.check(asked) == Asked(
        assigned_to="ana@example.com",
        status="resolved",
        resolving_comment="a test",
        add_tags=("pci", "vip"),
        remove_tags=("old",),
        comment="seen it",
    )


@pytest.mark.parametrize(
    ("asked", "said"),
    [
        (Asked(assigned_to="ana\nbob"), "an owner is one line of text"),
        (Asked(comment="  "), "a comment cannot be empty"),
        (Asked(status="resolved", resolving_comment=""), "resolved cannot be empty"),
        (Asked(add_tags=(" ",)), "a tag cannot be empty"),
        (Asked(remove_tags=("a\tb",)), "a tag is one line of text"),
        (Asked(status="redirected"), "cannot be given the status 'redirected'"),
        (Asked(status="awaitingAction"), "cannot be given the status 'awaitingAction'"),
        (Asked(determination="malware"), "a determination needs its classification"),
        (Asked(classification="benign", determination="other"), "unknown classification"),
        (Asked(classification="truePositive"), "truePositive needs its determination"),
        (
            Asked(classification="falsePositive", determination="malware"),
            "'malware' is not a determination of falsePositive",
        ),
        (
            Asked(classification="unknown", determination="other"),
            "an incident with no classification has no determination",
        ),
        (Asked(status="active", resolving_comment="done"), "only an incident being resolved"),
        (Asked(resolving_comment="done"), "only an incident being resolved"),
        (
            Asked(add_tags=("pci", "vip"), remove_tags=("vip",)),
            "a tag cannot be both added and removed: vip",
        ),
    ],
    ids=[
        "owner of two lines",
        "empty comment",
        "empty reason",
        "empty tag",
        "tag with a tab",
        "redirected",
        "awaiting action",
        "determination alone",
        "unknown classification",
        "classification alone",
        "determination of another",
        "not set with a determination",
        "reason while active",
        "reason alone",
        "tag both ways",
    ],
)
def test_what_cannot_be_asked_is_refused_before_anything_is_read(asked, said):
    with pytest.raises(InputError, match=said):
        changes.check(asked)
    with pytest.raises(InputError, match=said):
        changes.plan(an_incident(), asked)


def test_an_owner_is_given_to_an_incident_without_that_owner():
    planned = changes.plan(an_incident(), Asked(assigned_to="ana@example.com"))
    assert planned.changes == (Change("assigned_to", None, "ana@example.com"),)
    assert planned.body == {"assignedTo": "ana@example.com"}
    assert planned.comment is None
    assert planned.problem == ""


def test_an_incident_with_that_owner_already_is_left_alone_whatever_the_case():
    owned = an_incident(assignedTo="Ana@Example.com")
    planned = changes.plan(owned, Asked(assigned_to="ana@example.com"))
    assert (planned.changes, planned.body) == ((), {})


def test_an_owner_is_taken_away_only_where_there_is_one():
    owned = changes.plan(an_incident(assignedTo="ana@example.com"), Asked(assigned_to=""))
    assert owned.changes == (Change("assigned_to", "ana@example.com", None),)
    assert owned.body == {"assignedTo": None}
    assert changes.plan(an_incident(), Asked(assigned_to="")).changes == ()


def test_a_status_changes_only_when_it_differs():
    planned = changes.plan(an_incident(), Asked(status="inProgress"))
    assert planned.changes == (Change("status", "active", "inProgress"),)
    assert planned.body == {"status": "inProgress"}
    assert changes.plan(an_incident(status="inProgress"), Asked(status="inProgress")).body == {}


def test_a_classification_and_its_determination_are_sent_together():
    asked = Asked(classification="truePositive", determination="phishing")
    fresh = changes.plan(an_incident(), asked)
    assert fresh.changes == (
        Change("classification", "unknown", "truePositive"),
        Change("determination", "unknown", "phishing"),
    )
    assert fresh.body == {"classification": "truePositive", "determination": "phishing"}
    half = changes.plan(an_incident(classification="truePositive", determination="malware"), asked)
    assert half.changes == (Change("determination", "malware", "phishing"),)
    assert half.body == {"classification": "truePositive", "determination": "phishing"}
    same = changes.plan(an_incident(classification="truePositive", determination="phishing"), asked)
    assert (same.changes, same.body) == ((), {})


def test_a_classification_is_taken_away_with_its_determination():
    classified = an_incident(classification="falsePositive", determination="other")
    planned = changes.plan(classified, Asked(classification="unknown"))
    assert planned.body == {"classification": "unknown", "determination": "unknown"}
    assert changes.plan(an_incident(), Asked(classification="unknown")).body == {}
    # An incident Graph gives no classification at all is one that has none.
    bare = an_incident(classification=None, determination=None)
    assert changes.plan(bare, Asked(classification="unknown")).body == {}


def test_closing_sets_the_status_what_it_was_and_why():
    asked = Asked(
        status="resolved",
        classification="informationalExpectedActivity",
        determination="securityTesting",
        resolving_comment="the red team, as planned",
    )
    planned = changes.plan(an_incident(), asked)
    assert planned.body == {
        "status": "resolved",
        "classification": "informationalExpectedActivity",
        "determination": "securityTesting",
        "resolvingComment": "the red team, as planned",
    }
    assert [change.field for change in planned.changes] == [
        "status",
        "classification",
        "determination",
        "resolving_comment",
    ]
    closed = an_incident(
        status="resolved",
        classification="informationalExpectedActivity",
        determination="securityTesting",
        resolvingComment=" the red team, as planned ",
    )
    assert changes.plan(closed, asked).changes == ()
    another = changes.plan(closed, Asked(status="resolved", resolving_comment="a drill"))
    assert another.changes == (Change("resolving_comment", "the red team, as planned", "a drill"),)
    assert another.body == {"resolvingComment": "a drill"}


def test_tags_are_added_and_removed_from_those_people_gave():
    tagged = an_incident(customTags=["pci", "old"], systemTags=["Ransomware"])
    planned = changes.plan(tagged, Asked(add_tags=("vip", "pci"), remove_tags=("old", "gone")))
    assert planned.changes == (Change("tags", ["pci", "old"], ["pci", "vip"]),)
    assert planned.body == {"customTags": ["pci", "vip"]}


def test_tags_already_as_asked_are_left_alone_and_a_tag_is_matched_as_written():
    tagged = an_incident(customTags=["pci"], systemTags=["Ransomware"])
    assert changes.plan(tagged, Asked(add_tags=("pci",), remove_tags=("vip",))).body == {}
    # Defender's own tags are not ones to remove.
    assert changes.plan(tagged, Asked(remove_tags=("Ransomware",))).body == {}
    assert changes.plan(tagged, Asked(add_tags=("PCI",))).body == {"customTags": ["pci", "PCI"]}


def test_a_comment_is_added_unless_it_was_said_already():
    planned = changes.plan(an_incident(), Asked(comment="seen it"))
    assert planned.changes == (Change("comment", None, "seen it"),)
    assert (planned.body, planned.comment) == ({}, "seen it")
    said = an_incident(comments=[{"comment": " seen it\n"}, "not a comment", {"comment": None}])
    again = changes.plan(said, Asked(comment="seen it"))
    assert (again.changes, again.comment) == ((), None)
    assert changes.plan(said, Asked(comment="seen it twice")).comment == "seen it twice"


def test_an_incident_merged_into_another_is_not_changed():
    merged = an_incident(status="redirected", redirectIncidentId="7")
    planned = changes.plan(merged, Asked(assigned_to="ana@example.com", comment="mine"))
    assert (planned.changes, planned.body, planned.comment) == ((), {}, None)
    assert planned.problem == "merged into 7"
    unnamed = changes.plan(an_incident(status="redirected"), Asked(comment="mine"))
    assert unnamed.problem == "merged into another incident"


def plans(asked: Asked, *incidents: Incident) -> list[Plan]:
    return [changes.plan(one, asked) for one in incidents]


def test_nothing_is_changed_without_write():
    client = Recorder()
    asked = Asked(status="inProgress")
    outcomes, stopped = changes.carry_out(
        client, plans(asked, an_incident(1), an_incident(2, status="inProgress")), write=False
    )
    assert [outcome.result for outcome in outcomes] == ["to change", "as asked already"]
    assert [outcome.plan.incident.id for outcome in outcomes] == ["1", "2"]
    assert (client.made, stopped) == ([], None)


def test_write_changes_only_what_differs():
    client = Recorder()
    asked = Asked(status="inProgress")
    merged = an_incident(3, status="redirected", redirectIncidentId="9")
    outcomes, stopped = changes.carry_out(
        client,
        plans(asked, an_incident(1), an_incident(2, status="inProgress"), merged),
        write=True,
    )
    assert [outcome.result for outcome in outcomes] == [
        "changed",
        "as asked already",
        "merged into 9",
    ]
    assert (client.made, stopped) == (["1"], None)


def test_more_changes_than_the_limit_are_refused_before_any_is_made():
    client = Recorder()
    asked = Asked(status="inProgress")
    three = plans(asked, an_incident(1), an_incident(2), an_incident(3, status="inProgress"))
    with pytest.raises(InputError, match="2 incidents would change, and the most") as caught:
        changes.carry_out(client, three, write=True, limit=1)
    assert caught.value.hint == "run it without writing to see them, then raise the limit"
    assert client.made == []
    # Those already as asked do not count, and a dry run only says.
    outcomes, _stopped = changes.carry_out(client, three, write=True, limit=2)
    assert [outcome.result for outcome in outcomes] == ["changed", "changed", "as asked already"]
    dry, _stopped = changes.carry_out(Recorder(), three, write=False, limit=1)
    assert [outcome.result for outcome in dry] == ["to change", "to change", "as asked already"]


def test_the_limit_is_twenty_unless_told():
    assert changes.MAX_CHANGES == 20
    many = plans(Asked(status="inProgress"), *(an_incident(n) for n in range(1, 22)))
    with pytest.raises(InputError, match="21 incidents would change"):
        changes.carry_out(Recorder(), many, write=True)
    outcomes, _stopped = changes.carry_out(Recorder(), many[:20], write=True)
    assert {outcome.result for outcome in outcomes} == {"changed"}


def test_a_failure_stops_the_changes_and_says_what_was_not_attempted():
    client = Recorder("2")
    asked = Asked(status="inProgress")
    four = plans(
        asked,
        an_incident(1),
        an_incident(2),
        an_incident(3),
        an_incident(4, status="inProgress"),
    )
    outcomes, stopped = changes.carry_out(client, four, write=True)
    assert [outcome.result for outcome in outcomes] == [
        "changed",
        "failed",
        "not attempted",
        "as asked already",
    ]
    assert client.made == ["1"]
    assert isinstance(stopped, ApiError)
    assert stopped.status == 500
