import pytest

from fakes.gcp import NUMBER, PROJECT, TOKEN, FakeGoogle
from fakes.http import fake_session
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.gcp.clients import ERROR_HINTS
from libre_devops_helpers.gcp.resourcemanager import PAGE, REQUIREMENTS, ResourceManagerClient

BASE = "https://cloudresourcemanager.googleapis.com/v3"


def client(google=None):
    session, adapter = fake_session(google or FakeGoogle())
    return ResourceManagerClient.create(lambda: TOKEN, session=session), adapter


def test_a_project_is_read_by_its_id_or_its_number():
    manager, adapter = client()
    assert manager.project(PROJECT).number == NUMBER
    assert manager.project(NUMBER).id == PROJECT
    assert [request.url for request in adapter.requests] == [
        f"{BASE}/projects/{PROJECT}",
        f"{BASE}/projects/{NUMBER}",
    ]


def test_a_project_that_cannot_be_read_or_is_not_there_is_refused_the_same_way():
    manager, _adapter = client()
    with pytest.raises(ApiError, match="HTTP 403 PERMISSION_DENIED") as caught:
        manager.project("no-such-project")
    assert caught.value.hint == ERROR_HINTS["PERMISSION_DENIED"]


def test_something_that_is_not_a_project_never_reaches_the_url():
    manager, adapter = client()
    with pytest.raises(InputError):
        manager.project("../organizations/1")
    assert adapter.requests == []


def test_every_project_the_account_can_read_is_listed():
    manager, adapter = client()
    found = manager.projects()
    assert [(item.id, item.state) for item in found] == [
        (PROJECT, "ACTIVE"),
        ("old-project-456", "DELETE_REQUESTED"),
    ]
    assert adapter.requests[0].url == f"{BASE}/projects:search?pageSize={PAGE}"


def test_projects_that_come_in_pages_are_all_read():
    manager, adapter = client(FakeGoogle(page=1))
    assert len(manager.projects()) == 2
    assert [request.url.partition("?")[2] for request in adapter.requests] == [
        f"pageSize={PAGE}",
        f"pageSize={PAGE}&pageToken=1",
    ]


def test_it_needs_one_permission():
    assert REQUIREMENTS == ("resourcemanager.projects.get",)
