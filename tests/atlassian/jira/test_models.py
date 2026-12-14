from datetime import UTC, datetime

from fakes.atlassian import SITE, issue
from libre_devops_helpers.atlassian.jira import Issue, Person, Project, Transition


def test_an_issue_reads_every_field_and_tolerates_the_missing_ones():
    found = Issue.from_api(issue("OPS-7", "Patch", "Done", "Done"), SITE)
    assert (found.status, found.status_category, found.assignee, found.labels) == (
        "Done",
        "Done",
        "Ana",
        ("linux",),
    )
    assert found.updated == datetime(2026, 9, 25, 9, 0, tzinfo=UTC)
    assert found.assignee_id == "acc1"
    bare = Issue.from_api({"key": "OPS-8", "fields": {}}, SITE)
    assert (bare.assignee, bare.priority, bare.created) == ("", "", None)
    assert bare.assignee_id == ""
    assert Issue.from_api(issue("OPS-9", "Free", assigned=False), SITE).assignee_id == ""


def test_a_project_links_to_its_board():
    found = Project.from_api(
        {"id": "1", "key": "OPS", "name": "Ops", "projectTypeKey": "software"}, SITE
    )
    assert found.url == f"{SITE}/browse/OPS"


def test_a_person_is_read_with_what_their_privacy_settings_show():
    shown = Person.from_api(
        {"accountId": "acc1", "displayName": "Ana", "emailAddress": "ana@example.com"}
    )
    assert shown == Person("acc1", "Ana", "ana@example.com", True)
    hidden = Person.from_api({"accountId": "acc3", "displayName": "Bea", "emailAddress": None})
    assert (hidden.email, hidden.active) == ("", True)
    assert Person.from_api({"accountId": "acc4", "active": False}).active is False
    assert Person.from_api({"accountId": "acc5", "active": "no"}).active is True


def test_a_transition_needs_the_fields_its_screen_requires_that_have_no_default():
    found = Transition.from_api(
        {
            "id": "31",
            "name": "Resolve",
            "to": {"name": "Done", "statusCategory": {"name": "Done"}},
            "fields": {
                "resolution": {"name": "Resolution", "required": True, "hasDefaultValue": False},
                "customfield_1": {"required": True},
                "assignee": {"name": "Assignee", "required": False},
                "priority": {"name": "Priority", "required": True, "hasDefaultValue": True},
                "odd": "not a field",
            },
        }
    )
    assert found == Transition("31", "Resolve", "Done", ("Resolution", "customfield_1"))
    bare = Transition.from_api({"id": "2"})
    assert (bare.name, bare.to, bare.needs) == ("", "", ())
