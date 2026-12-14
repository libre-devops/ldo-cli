import pytest

from fakes.incidents import incident
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.microsoft.incidents import Incident, changes
from libre_devops_helpers.microsoft.incidents.changes import Asked, Change, Plan


def an_incident(number: int = 1, **extra) -> Incident:
    return Incident.from_graph(incident(number, **extra))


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
    assert "--max-changes" in (caught.value.hint or "")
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
