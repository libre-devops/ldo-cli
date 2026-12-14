import pytest
import requests

from fakes.atlassian import EMAIL, ENV, SITE, FakeSite, document
from fakes.http import fake_session
from libre_devops_helpers.atlassian import Profile
from libre_devops_helpers.atlassian.jira import (
    DEFAULT_JQL,
    WRITE_HINT,
    Issue,
    JiraClient,
    Person,
    Transition,
    changes,
)
from libre_devops_helpers.atlassian.jira.changes import Asked, Plan, Step
from libre_devops_helpers.core.errors import ApiError, InputError


def jira(site=None):
    session, _ = fake_session(site or FakeSite())
    return JiraClient.for_profile(Profile("work", SITE, EMAIL), ENV, session=session)


def test_a_search_follows_its_page_tokens_up_to_the_limit():
    site = FakeSite()
    with jira(site) as client:
        found = client.issues("project = OPS", limit=4)
        assert [item.key for item in found] == ["OPS-1", "OPS-2", "OPS-3", "OPS-4"]
        assert client.issues(limit=100)[-1].key == "OPS-5"
    assert any("nextPageToken" not in url for url in site.requests)
    with pytest.raises(ValueError, match="limit must be at least 1"):
        jira().issues(limit=0)


def test_an_unbounded_search_is_refused_with_jiras_reason():
    with pytest.raises(ApiError, match="Unbounded JQL"):
        jira().issues("ORDER BY updated")
    assert DEFAULT_JQL.startswith("statusCategory != Done")


def test_one_issue_has_its_description_as_markdown():
    found = jira().issue("ops-1")
    assert (found.key, found.url) == ("OPS-1", f"{SITE}/browse/OPS-1")
    assert found.description == "Patch **web01** tonight.\n\n- drain"
    with pytest.raises(InputError):
        jira().issue("OPS 1")
    with pytest.raises(ApiError, match="Issue does not exist"):
        jira().issue("OPS-99")


def test_projects_are_every_page_of_them_and_who_am_i():
    with jira() as client:
        assert [project.key for project in client.projects()] == ["OPS", "SEC"]
        assert client.whoami()["displayName"] == "Ana"


def test_an_issue_read_for_a_change_is_read_without_its_description():
    site = FakeSite()
    found = jira(site).issue(" ops-2 ", description=False)
    assert (found.key, found.description, found.assignee_id) == ("OPS-2", "", "")
    assert "expand" not in site.requests[-1]
    assert "description" not in site.requests[-1]
    assert jira(site).issue("OPS-1", description=False).assignee_id == "acc1"
    # An issue that moved to another project answers to the key it had.
    assert jira(site).issue("OLD-1").key == "OPS-1"


def test_me_is_whoever_the_token_is_for():
    assert jira().me() == Person("acc1", "Ana", EMAIL, True)


def test_comments_are_every_page_of_them_as_text():
    site = FakeSite()
    site.comments["OPS-1"] = [document("One"), document("Two", "lines"), document("Three")]
    with jira(site) as client:
        assert client.comments("ops-1") == ["One", "Two\nlines", "Three"]
        asked = [url for url in site.requests if "/comment" in url]
        assert [url.split("?")[1] for url in asked] == [
            "startAt=0&maxResults=100",
            "startAt=2&maxResults=100",
        ]
        assert client.comments("OPS-2") == []
    with pytest.raises(InputError, match="not an issue key"):
        jira().comments("OPS-1/../OPS-2")


def test_comments_stop_when_a_page_is_empty_or_says_no_total():
    replies = [
        {"comments": [{"body": document("One")}], "total": 5},
        {"comments": [], "total": 5},
        {"comments": [{"body": document("Only")}]},
    ]

    def handler(request):
        return (200, replies.pop(0))

    session, _ = fake_session(handler)
    with JiraClient.for_profile(Profile("work", SITE, EMAIL), ENV, session=session) as client:
        assert client.comments("OPS-1") == ["One"]
        assert client.comments("OPS-1") == ["Only"]


def test_transitions_are_the_moves_an_issue_can_make_with_what_each_needs():
    site = FakeSite()
    with jira(site) as client:
        assert client.transitions("ops-1") == [
            Transition("11", "Start", "In Progress"),
            Transition("12", "Start review", "In Review"),
        ]
        assert "expand=transitions.fields" in site.requests[-1]
        site.issues[0]["fields"]["status"]["name"] = "Done"
        assert client.transitions("OPS-1") == [Transition("41", "Reopen", "To Do", ("Reason",))]


def test_a_transition_that_cannot_be_made_now_is_not_among_them():
    moves = [
        {"id": "1", "name": "Go", "to": {"name": "Done"}, "isAvailable": False},
        {"id": "2", "name": "Wait", "to": {"name": "Waiting"}},
        "not a transition",
    ]
    session, _ = fake_session(lambda request: (200, {"transitions": moves}))
    with JiraClient.for_profile(Profile("work", SITE, EMAIL), ENV, session=session) as client:
        assert [move.id for move in client.transitions("OPS-1")] == ["2", ""]


def test_people_who_can_be_given_a_projects_issues_are_found_by_what_they_start_with():
    site = FakeSite()
    with jira(site) as client:
        found = client.assignable("OPS", " be ")
        assert [(person.account_id, person.name, person.email) for person in found] == [
            ("acc2", "Ben Brown", "ben@example.com"),
            ("acc3", "Bea Black", ""),
        ]
        assert site.requests[-1].endswith(
            "/user/assignable/search?project=OPS&query=be&maxResults=50"
        )
        assert [person.active for person in client.assignable("OPS", "cal")] == [False]
        assert client.assignable("SEC", "ben") == []
        with pytest.raises(ApiError, match="No project could be found"):
            client.assignable("NOPE", "ana")


@pytest.mark.parametrize(
    ("project", "query"),
    [("OPS&x=1", "ana"), ("", "ana"), ("OPS", " "), ("OPS", "ana\nben")],
    ids=["a project that is not a key", "no project", "nothing to find by", "two lines"],
)
def test_a_search_for_people_is_checked_before_it_is_sent(project, query):
    site = FakeSite()
    with pytest.raises(InputError):
        jira(site).assignable(project, query)
    assert site.requests == []


def test_a_plans_steps_are_each_sent_their_own_way_in_order():
    site = FakeSite()
    with jira(site) as client:
        planned = changes.read(
            client,
            ["ops-2"],
            Asked(
                assignee="ben@example.com",
                status="To Do",
                add_labels=("vip",),
                remove_labels=("linux",),
                comment="Stopped",
            ),
        )[0]
        client.change(planned)
        assert site.sent == [
            ("PUT", "/issue/OPS-2/assignee", {"accountId": "acc2"}),
            ("PUT", "/issue/OPS-2", {"update": {"labels": [{"remove": "linux"}, {"add": "vip"}]}}),
            ("POST", "/issue/OPS-2/transitions", {"transition": {"id": "21"}}),
            ("POST", "/issue/OPS-2/comment", {"body": document("Stopped")}),
        ]
        after = client.issue("OPS-2", description=False)
        assert (after.assignee, after.status, after.labels) == ("Ben Brown", "To Do", ("vip",))
        assert client.comments("OPS-2") == ["Stopped"]
        client.change(Plan(after))
        assert len(site.sent) == 4


@pytest.mark.parametrize(
    "key",
    ["OPS-1/../OPS-2", "OPS-1?notifyUsers=false", "", "OPS-1\nOPS-2"],
    ids=["a path", "a query", "none", "a line break"],
)
def test_a_plan_for_something_that_is_not_an_issue_key_is_never_sent(key):
    # A plan is made from what Jira said, but one made by hand goes into a path all the same.
    site = FakeSite()
    not_one = Issue.from_api({"key": key, "fields": {}}, SITE)
    planned = Plan(not_one, steps=(Step("comment", {"body": document("Hello")}),))
    with pytest.raises(InputError, match="is not an issue key"):
        jira(site).change(planned)
    assert site.requests == []


def test_an_issue_is_given_to_nobody_with_a_null_account():
    site = FakeSite()
    with jira(site) as client:
        client.change(changes.read(client, ["OPS-1"], Asked(assignee=""))[0])
        assert site.sent == [("PUT", "/issue/OPS-1/assignee", {"accountId": None})]
        assert client.issue("OPS-1", description=False).assignee == ""


def test_a_change_refused_says_what_changing_an_issue_takes():
    site = FakeSite()
    site.refuse["OPS-1"] = (403, {"errorMessages": ["You do not have permission."]})
    with jira(site) as client:
        planned = changes.read(client, ["OPS-1"], Asked(add_labels=("vip",), comment="Hello"))[0]
        with pytest.raises(ApiError) as caught:
            client.change(planned)
    assert (caught.value.status, caught.value.hint) == (403, WRITE_HINT)
    assert "Add Comments" in WRITE_HINT
    # The step that was refused is the last one sent.
    assert [path for _method, path, _body in site.sent] == ["/issue/OPS-1"]


def test_a_change_jira_will_not_make_says_why_in_jiras_words():
    site = FakeSite()
    with jira(site) as client:
        reopen = Plan(client.issue("OPS-1"), steps=(Step("status", {"transition": {"id": "41"}}),))
        with pytest.raises(ApiError) as caught:
            client.change(reopen)
        assert caught.value.status == 400
        assert "Transition id is not valid for this issue." in str(caught.value)
        assert caught.value.hint != WRITE_HINT
        nobody = Plan(client.issue("OPS-1"), steps=(Step("assignee", {"accountId": "gone"}),))
        with pytest.raises(ApiError) as unknown:
            client.change(nobody)
        assert "assignee: User does not exist." in str(unknown.value)


@pytest.mark.parametrize(
    ("field", "body", "attempts"),
    [
        ("comment", {"body": document("Hello")}, 1),
        ("status", {"transition": {"id": "11"}}, 1),
        ("labels", {"update": {"labels": [{"add": "vip"}]}}, 2),
        ("assignee", {"accountId": "acc2"}, 2),
    ],
    ids=["a comment", "a transition", "labels", "an assignee"],
)
def test_only_a_change_that_is_safe_to_repeat_is_sent_again(field, body, attempts):
    # A comment sent twice is there twice, and a transition taken twice may move the issue
    # on again: neither is sent again once it may have been taken.
    site = FakeSite()
    asked: list[str] = []

    def handler(request):
        if request.method == "GET":
            return site(request)
        asked.append(request.method)
        if len(asked) == 1:
            return requests.ConnectionError("the line dropped")
        return site(request)

    session, _ = fake_session(handler)
    waits: list[float] = []
    with JiraClient.for_profile(Profile("work", SITE, EMAIL), ENV, session=session) as client:
        client.api._sleep = waits.append  # no test waits on a real clock
        planned = Plan(client.issue("OPS-1", description=False), steps=(Step(field, body),))
        if attempts == 1:
            with pytest.raises(ApiError) as caught:
                client.change(planned)
            assert "it was not sent again" in caught.value.hint
        else:
            client.change(planned)
    assert len(asked) == attempts
    assert len(waits) == attempts - 1
