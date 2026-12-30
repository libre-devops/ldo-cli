from datetime import UTC, datetime

from fakes.gcp import NUMBER, ORGANISATION, PROJECT, project
from libre_devops_helpers.gcp.resourcemanager import ACTIVE, Project


def test_a_project_is_read_with_its_number_parent_and_labels():
    found = Project.from_json(project(labels={"environment": "dev", "managed_by": "terraform"}))
    assert found == Project(
        id=PROJECT,
        number=NUMBER,
        name="My project",
        parent=ORGANISATION,
        state=ACTIVE,
        labels={"environment": "dev", "managed_by": "terraform"},
        created=datetime(2026, 1, 2, 3, 4, 5, 678000, tzinfo=UTC),
    )
    assert found.active


def test_a_project_with_no_parent_or_labels_and_on_its_way_out():
    found = Project.from_json(project(parent=None, state="DELETE_REQUESTED"))
    assert (found.parent, found.labels, found.active) == ("", {}, False)


def test_a_reply_that_says_nothing_is_an_empty_project():
    assert Project.from_json({}) == Project("", "", "", "", "", {})
