import pytest

from fakes.atlassian import ANA, BEA, BEN, CAL, EMAIL, ENV, SITE, FakeSite, document, issue
from fakes.http import fake_session
from libre_devops_helpers.atlassian import Profile, adf
from libre_devops_helpers.atlassian.jira import Issue, JiraClient, Person, Transition, changes
from libre_devops_helpers.atlassian.jira.changes import Asked, Change, Plan, Step
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, InputError, NotFoundError

BEN_BROWN = Person.from_api(BEN)
START = Transition("11", "Start", "In Progress")
RESOLVE = Transition("31", "Resolve", "Done")
WONT_DO = Transition("32", "Won't do", "Done")
REOPEN = Transition("41", "Reopen", "To Do", needs=("Reason", "Severity"))


def an_issue(key: str = "OPS-1", status: str = "To Do", **extra) -> Issue:
    return Issue.from_api(issue(key, f"Patch {key}", status, status, **extra), SITE)


def jira(site: FakeSite) -> JiraClient:
    session, _ = fake_session(site)
    return JiraClient.for_profile(Profile("work", SITE, EMAIL), ENV, session=session)


def paths(site: FakeSite) -> list[str]:
    """What was asked of the site, each without its address or its query."""
    return [url.removeprefix(f"{SITE}/rest/api/3").split("?")[0] for url in site.requests]


# What is asked ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("asked", "problem"),
    [
        (Asked(), "nothing to change"),
        (Asked(assignee="ben", me=True), "an issue goes to one person: you, or the one named"),
        (Asked(via="Resolve"), "a transition is named only with the status it leads to"),
        (Asked(assignee="ben\nbrown"), "an assignee is one line of text"),
        (Asked(status=" "), "a status cannot be empty"),
        (Asked(status="Done\x00"), "a status is one line of text"),
        (Asked(status="Done", via=""), "a transition cannot be empty"),
        (Asked(add_labels=("",)), "a label cannot be empty"),
        (Asked(add_labels=("needs review",)), "a label has no spaces in it: 'needs review'"),
        (Asked(remove_labels=("a\tb",)), "a label is one line of text"),
        (Asked(add_labels=("x" * 256,)), "a label is 255 characters at most"),
        (
            Asked(add_labels=("vip", " vip", "pci"), remove_labels=("vip", "vip")),
            "a label cannot be both added and removed: vip",
        ),
        (Asked(comment=" \n "), "a comment cannot be empty"),
        (Asked(comment="Seen\x07 it"), "a comment is text: it cannot hold control characters"),
    ],
    ids=[
        "nothing",
        "me and another",
        "a transition alone",
        "two lines of a name",
        "no status",
        "a status with a control character",
        "no transition",
        "no label",
        "a label of two words",
        "a label with a tab",
        "a label too long",
        "a label both ways",
        "no comment",
        "a comment with a control character",
    ],
)
def test_what_cannot_be_asked_is_refused_before_anything_is_read(asked, problem):
    with pytest.raises(InputError) as caught:
        changes.check(asked)
    assert str(caught.value) == problem
    with pytest.raises(InputError):
        changes.plan(an_issue(), asked)


def test_what_is_asked_is_trimmed_and_each_label_kept_once():
    asked = Asked(
        assignee="  ben ",
        status=" Done ",
        via=" Resolve\t",
        add_labels=(" vip", "vip", "PCI"),
        remove_labels=("old ",),
        comment="\n  Patched tonight. \n\n Rebooted\tat 02:00 \n",
    )
    assert changes.check(asked) == Asked(
        assignee="ben",
        status="Done",
        via="Resolve",
        add_labels=("vip", "PCI"),
        remove_labels=("old",),
        comment="Patched tonight.\nRebooted\tat 02:00",
    )
    assert len(changes.check(Asked(add_labels=("x" * 255,))).add_labels[0]) == 255
    assert changes.check(Asked(assignee="  ")).assignee == ""


# Who has it ------------------------------------------------------------------------------


def test_an_issue_goes_to_the_person_found_by_their_account():
    planned = changes.plan(an_issue(), Asked(assignee="ben"), assignee=BEN_BROWN)
    assert planned.changes == (Change("assignee", "Ana", "Ben Brown"),)
    assert planned.steps == (Step("assignee", {"accountId": "acc2"}),)
    assert planned.problem == ""


def test_an_issue_someone_has_already_is_left_alone():
    ana = Person.from_api(ANA)
    planned = changes.plan(an_issue(), Asked(assignee="ANA"), assignee=ana)
    assert planned == Plan(an_issue())
    # Another account by the same name is another person.
    namesake = Person("acc9", "Ana")
    again = changes.plan(an_issue(), Asked(assignee="ana"), assignee=namesake)
    assert again.changes == (Change("assignee", "Ana", "Ana"),)
    assert again.steps == (Step("assignee", {"accountId": "acc9"}),)


def test_an_issue_goes_to_me_or_to_nobody():
    free = an_issue(assigned=False)
    mine = changes.plan(free, Asked(me=True), assignee=Person.from_api(ANA))
    assert mine.changes == (Change("assignee", None, "Ana"),)
    assert mine.steps == (Step("assignee", {"accountId": "acc1"}),)
    nobodys = changes.plan(an_issue(), Asked(assignee=""))
    assert nobodys.changes == (Change("assignee", "Ana", None),)
    assert nobodys.steps == (Step("assignee", {"accountId": None}),)
    assert changes.plan(free, Asked(assignee="")) == Plan(free)


@pytest.mark.parametrize("asked", [Asked(assignee="ben"), Asked(me=True)], ids=["named", "me"])
def test_a_person_asked_for_has_to_be_found_first(asked):
    with pytest.raises(ValueError, match="has to be found"):
        changes.plan(an_issue(), asked)


@pytest.mark.parametrize(
    ("text", "found", "account"),
    [
        ("ben@example.com", [BEN, BEA], "acc2"),
        ("BEN@EXAMPLE.COM", [BEN, BEA], "acc2"),
        ("bea black", [BEN, BEA], "acc3"),
        ("ana", [ANA, {"accountId": "acc8", "displayName": "Anab", "active": True}], "acc1"),
        ("be", [BEA], "acc3"),
        ("c", [CAL, BEN], "acc2"),
        ("  Ben@Example.com ", [BEN, BEA], "acc2"),
    ],
    ids=[
        "an email",
        "an email in capitals",
        "a whole name",
        "a name among longer",
        "the only one",
        "the only one still here",
        "an email with spaces around it",
    ],
)
def test_the_person_meant_is_the_exact_one_or_the_only_one(text, found, account):
    people = [Person.from_api(person) for person in found]
    assert changes.chosen(people, text, "OPS").account_id == account


def test_nobody_found_and_several_found_are_both_refused():
    with pytest.raises(NotFoundError) as nobody:
        changes.chosen([], "zed", "OPS")
    assert str(nobody.value) == "nobody who can be given issues in OPS matches 'zed'"
    assert "their email" in nobody.value.hint
    with pytest.raises(NotFoundError):
        changes.chosen([Person.from_api(CAL)], "cal", "OPS")
    with pytest.raises(AmbiguousError) as several:
        changes.chosen([Person.from_api(BEN), Person.from_api(BEA)], "be", "OPS")
    assert str(several.value) == "2 people who can be given issues in OPS match 'be'"
    assert several.value.hint == "give more of the name, or the email: Ben Brown, Bea Black"
    twins = [Person("acc1", "Sam"), Person("acc2", "sam"), Person("acc3", "Sammy")]
    with pytest.raises(AmbiguousError) as same:
        changes.chosen(twins, "sam", "OPS")
    assert same.value.hint == "give more of the name, or the email: Sam, sam"


def test_a_long_list_of_people_is_cut_short():
    crowd = [Person(f"acc{number}", f"Sam {number}") for number in range(12)]
    with pytest.raises(AmbiguousError) as caught:
        changes.chosen(crowd, "sam", "OPS")
    assert str(caught.value).startswith("12 people")
    assert caught.value.hint.endswith("Sam 8, Sam 9, ...")
    with pytest.raises(AmbiguousError) as ten:
        changes.chosen(crowd[:10], "sam", "OPS")
    assert ten.value.hint.endswith("Sam 8, Sam 9")


# Its labels ------------------------------------------------------------------------------


def test_labels_are_added_and_removed_each_on_its_own():
    planned = changes.plan(
        an_issue(), Asked(add_labels=("vip", "linux", "pci"), remove_labels=("linux2", "old"))
    )
    assert planned.changes == (Change("labels", ["linux"], ["linux", "vip", "pci"]),)
    assert planned.steps == (
        Step("labels", {"update": {"labels": [{"add": "vip"}, {"add": "pci"}]}}),
    )
    swapped = changes.plan(an_issue(), Asked(add_labels=("Linux",), remove_labels=("linux",)))
    assert swapped.changes == (Change("labels", ["linux"], ["Linux"]),)
    assert swapped.steps == (
        Step("labels", {"update": {"labels": [{"remove": "linux"}, {"add": "Linux"}]}}),
    )


@pytest.mark.parametrize(
    "asked",
    [Asked(add_labels=("linux",)), Asked(remove_labels=("Linux",)), Asked(remove_labels=("vip",))],
    ids=["has it", "has it in other capitals", "has not got it"],
)
def test_labels_already_as_asked_are_left_alone(asked):
    assert changes.plan(an_issue(), asked) == Plan(an_issue())


def test_the_last_label_taken_away_leaves_none():
    planned = changes.plan(an_issue(), Asked(remove_labels=("linux",)))
    assert planned.changes == (Change("labels", ["linux"], []),)


# Where it stands -------------------------------------------------------------------------


def test_an_issue_moves_by_the_transition_that_leads_to_the_status():
    planned = changes.plan(an_issue(), Asked(status="in progress"), transitions=[RESOLVE, START])
    assert planned.changes == (Change("status", "To Do", "In Progress"),)
    assert planned.steps == (Step("status", {"transition": {"id": "11"}}),)


def test_an_issue_in_the_status_already_is_left_alone_whatever_it_can_do():
    there = an_issue(status="Done")
    assert changes.plan(there, Asked(status=" done "), transitions=[REOPEN]) == Plan(there)
    assert changes.plan(there, Asked(status="DONE", via="Nope")) == Plan(there)


def test_a_status_nothing_leads_to_is_refused_saying_where_it_can_go():
    with pytest.raises(InputError) as caught:
        changes.plan(an_issue(), Asked(status="Blocked"), transitions=[START, RESOLVE])
    assert str(caught.value) == "OPS-1 cannot go from To Do to Blocked"
    assert caught.value.hint == (
        "from there it can go to: In Progress (by Start), Done (by Resolve)"
    )
    with pytest.raises(InputError) as stuck:
        changes.plan(an_issue(), Asked(status="Done"))
    assert stuck.value.hint.startswith("nothing moves it from there for this account")


def test_several_transitions_to_one_status_need_one_named():
    moves = [START, RESOLVE, WONT_DO]
    with pytest.raises(AmbiguousError) as caught:
        changes.plan(an_issue(), Asked(status="Done"), transitions=moves)
    assert str(caught.value) == "2 transitions take OPS-1 from To Do to Done"
    assert caught.value.hint == "say which to take: Resolve, Won't do"
    planned = changes.plan(an_issue(), Asked(status="done", via="won't DO"), transitions=moves)
    assert planned.steps == (Step("status", {"transition": {"id": "32"}}),)
    with pytest.raises(InputError) as wrong:
        changes.plan(an_issue(), Asked(status="Done", via="Start"), transitions=moves)
    assert str(wrong.value) == "OPS-1 cannot go from To Do to Done by Start"
    twins = [RESOLVE, Transition("33", "resolve", "Done")]
    with pytest.raises(AmbiguousError) as same:
        changes.plan(an_issue(), Asked(status="Done", via="Resolve"), transitions=twins)
    assert str(same.value) == "2 transitions take OPS-1 from To Do to Done by Resolve"


def test_a_transition_whose_screen_wants_a_field_is_left_to_jira():
    done = an_issue(status="Done")
    with pytest.raises(InputError) as caught:
        changes.plan(done, Asked(status="To Do"), transitions=[REOPEN])
    assert str(caught.value) == "OPS-1: Reopen will not go without Reason, Severity"
    assert caught.value.hint == "make that move in Jira, where its screen asks for them"


# Its comments ----------------------------------------------------------------------------


def test_a_comment_is_sent_as_a_document_of_its_lines():
    planned = changes.plan(an_issue(), Asked(comment=" Patched.\n\nRebooted. "))
    assert planned.changes == (Change("comment", None, "Patched.\nRebooted."),)
    assert planned.steps == (Step("comment", {"body": document("Patched.", "Rebooted.")}),)


def test_a_comment_said_already_is_not_said_again():
    said = ["Seen it", "Patched.\nRebooted."]
    assert changes.plan(an_issue(), Asked(comment="Patched.\n Rebooted.\n"), comments=said) == (
        Plan(an_issue())
    )
    for other in ("patched.\nRebooted.", "Patched.", "Patched. Rebooted."):
        assert changes.plan(an_issue(), Asked(comment=other), comments=said).steps


def test_everything_asked_at_once_is_sent_in_one_order():
    asked = Asked(assignee="ben", status="Done", add_labels=("vip",), comment="Done tonight")
    planned = changes.plan(an_issue(), asked, assignee=BEN_BROWN, transitions=[RESOLVE])
    assert [change.field for change in planned.changes] == [
        "assignee",
        "labels",
        "status",
        "comment",
    ]
    assert [step.field for step in planned.steps] == ["assignee", "labels", "status", "comment"]
    asked_again = Asked(assignee="ben", status="To Do", add_labels=("linux",), comment="Seen it")
    assert changes.plan(
        an_issue(assigned=False), asked_again, assignee=BEN_BROWN, comments=["Seen it"]
    ).steps == (Step("assignee", {"accountId": "acc2"}),)


# Reading what a plan needs -----------------------------------------------------------------


def test_each_issue_is_read_once_in_the_order_given_by_the_key_it_has_now():
    site = FakeSite()
    with jira(site) as client:
        plans = changes.read(
            client, ["ops-3", "OLD-1", "OPS-1", "OPS-3"], Asked(add_labels=("vip",))
        )
    assert [planned.issue.key for planned in plans] == ["OPS-3", "OPS-1"]
    assert paths(site) == ["/issue/OPS-3", "/issue/OLD-1", "/issue/OPS-1", "/issue/OPS-3"]
    assert all("renderedFields" not in url for url in site.requests)
    assert site.sent == []


def test_an_issue_named_again_has_nothing_more_read_about_it():
    site = FakeSite()
    with jira(site) as client:
        plans = changes.read(client, ["OPS-1", "OLD-1", "ops-1"], Asked(comment="Hello"))
        assert [planned.issue.key for planned in plans] == ["OPS-1"]
        # Its comments are read the once, however many times it is named.
        assert paths(site) == [
            "/issue/OPS-1",
            "/issue/OPS-1/comment",
            "/issue/OLD-1",
            "/issue/OPS-1",
        ]
        site.requests.clear()
        changes.read(client, ["OPS-3", "OPS-3"], Asked(status="In Progress"))
        assert paths(site) == ["/issue/OPS-3", "/issue/OPS-3/transitions", "/issue/OPS-3"]


def test_only_what_the_request_needs_is_read():
    site = FakeSite()
    with jira(site) as client:
        changes.read(client, ["OPS-1", "OPS-2"], Asked(status="In Progress"))
        # OPS-2 is in progress already, so what it can do next is not asked.
        assert paths(site) == ["/issue/OPS-1", "/issue/OPS-1/transitions", "/issue/OPS-2"]
        assert "expand=transitions.fields" in site.requests[1]
        site.requests.clear()
        changes.read(client, ["OPS-1"], Asked(comment="Seen it"))
        assert paths(site) == ["/issue/OPS-1", "/issue/OPS-1/comment"]
        site.requests.clear()
        changes.read(client, ["OPS-1", "OPS-2", "OPS-3"], Asked(assignee="ben br"))
        # One search a project, however many of its issues.
        assert paths(site) == [
            "/issue/OPS-1",
            "/user/assignable/search",
            "/issue/OPS-2",
            "/issue/OPS-3",
        ]
        site.requests.clear()
        changes.read(client, ["OPS-1", "OPS-2"], Asked(me=True))
        assert paths(site) == ["/myself", "/issue/OPS-1", "/issue/OPS-2"]
        site.requests.clear()
        changes.read(client, ["OPS-1"], Asked(assignee=""))
        assert paths(site) == ["/issue/OPS-1"]


def test_plans_are_made_from_what_was_read():
    site = FakeSite()
    site.comments["OPS-2"] = [document("One"), document("Two"), document("Seen", "it")]
    with jira(site) as client:
        said = changes.read(client, ["OPS-1", "OPS-2", "OPS-3"], Asked(comment="Seen\nit"))
        assert [bool(planned.changes) for planned in said] == [True, False, True]
        given = changes.read(client, ["OPS-1", "OPS-2"], Asked(assignee="ben@example.com"))
        assert [planned.changes for planned in given] == [
            (Change("assignee", "Ana", "Ben Brown"),),
            (Change("assignee", None, "Ben Brown"),),
        ]
        mine = changes.read(client, ["OPS-1", "OPS-2"], Asked(me=True))
        assert [bool(planned.changes) for planned in mine] == [False, True]
        moved = changes.read(client, ["OPS-1", "OPS-2"], Asked(status="In Progress"))
        assert [planned.steps for planned in moved] == [
            (Step("status", {"transition": {"id": "11"}}),),
            (),
        ]


def test_an_issue_that_cannot_be_read_or_changed_as_asked_stops_the_reading():
    site = FakeSite()
    with jira(site) as client:
        with pytest.raises(ApiError, match="Issue does not exist"):
            changes.read(client, ["OPS-1", "OPS-99"], Asked(add_labels=("vip",)))
        with pytest.raises(InputError, match="not an issue key"):
            changes.read(client, ["OPS-1", "nope"], Asked(add_labels=("vip",)))
        with pytest.raises(AmbiguousError, match="2 transitions take OPS-2"):
            changes.read(client, ["OPS-2", "OPS-1"], Asked(status="Done"))
        with pytest.raises(InputError, match="OPS-1 cannot go from To Do to Done"):
            changes.read(client, ["OPS-1", "OPS-2"], Asked(status="Done"))
        with pytest.raises(AmbiguousError, match="2 people"):
            changes.read(client, ["OPS-1"], Asked(assignee="be"))
        with pytest.raises(NotFoundError, match="nobody who can be given issues in OPS"):
            changes.read(client, ["OPS-1"], Asked(assignee="cal"))
        with pytest.raises(InputError, match="nothing to change"):
            changes.read(client, ["OPS-1"], Asked())
    assert site.sent == []


# Carrying plans out ------------------------------------------------------------------------


def test_plans_are_carried_out_through_the_client_only_with_write():
    site = FakeSite()
    asked = Asked(status="In Progress", comment="Starting")
    with jira(site) as client:
        plans = changes.read(client, ["OPS-1", "OPS-2"], asked)
        dry, stopped = changes.carry_out(client, plans, write=False)
        assert [outcome.result for outcome in dry] == ["to change", "to change"]
        assert (site.sent, stopped) == ([], None)
        done, stopped = changes.carry_out(client, plans, write=True)
        assert [outcome.result for outcome in done] == ["changed", "changed"]
        assert stopped is None
        assert site.sent == [
            ("POST", "/issue/OPS-1/transitions", {"transition": {"id": "11"}}),
            ("POST", "/issue/OPS-1/comment", {"body": adf.from_text("Starting")}),
            ("POST", "/issue/OPS-2/comment", {"body": adf.from_text("Starting")}),
        ]
        again = changes.read(client, ["OPS-1", "OPS-2"], asked)
        assert [planned.changes for planned in again] == [(), ()]
        assert [outcome.result for outcome in changes.carry_out(client, again, write=True)[0]] == [
            "as asked already",
            "as asked already",
        ]
    assert len(site.sent) == 3


def test_more_issues_than_the_limit_change_none():
    site = FakeSite()
    with jira(site) as client:
        plans = changes.read(client, ["OPS-1", "OPS-2", "OPS-3"], Asked(add_labels=("vip",)))
        with pytest.raises(InputError) as caught:
            changes.carry_out(client, plans, write=True, limit=2)
        assert str(caught.value) == "3 issues would change, and the most in one run is 2"
        assert site.sent == []
        assert changes.MAX_CHANGES == 20


def test_a_change_refused_stops_the_rest():
    site = FakeSite()
    site.refuse["OPS-2"] = (403, {"errorMessages": ["You do not have permission."]})
    with jira(site) as client:
        plans = changes.read(client, ["OPS-1", "OPS-2", "OPS-3"], Asked(add_labels=("vip",)))
        outcomes, stopped = changes.carry_out(client, plans, write=True)
    assert [outcome.result for outcome in outcomes] == ["changed", "failed", "not attempted"]
    assert isinstance(stopped, ApiError)
    assert stopped.status == 403
    assert [path for _method, path, _body in site.sent] == ["/issue/OPS-1", "/issue/OPS-2"]
