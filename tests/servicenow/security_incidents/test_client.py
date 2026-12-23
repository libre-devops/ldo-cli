import pytest

from fakes.http import fake_session
from fakes.servicenow import (
    BOB_ID,
    GROUP_ID,
    INSTANCE,
    PASSWORD,
    USER_ID,
    USERNAME,
    FakeInstance,
    add_security_incidents,
)
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, InputError, NotFoundError
from libre_devops_helpers.servicenow.auth import BasicCredential
from libre_devops_helpers.servicenow.instance import SIR_TABLE
from libre_devops_helpers.servicenow.security_incidents import (
    TABLE,
    SecurityIncidentClient,
    is_sys_id,
)
from libre_devops_helpers.servicenow.tables import TableClient


def client(instance: FakeInstance) -> SecurityIncidentClient:
    session, _ = fake_session(instance)
    credential = BasicCredential(USERNAME, PASSWORD)
    tables = TableClient.create(INSTANCE, credential.authorization, scheme="Basic", session=session)
    return SecurityIncidentClient(tables)


def test_the_hierarchy_is_the_table_and_those_it_extends_nearest_first():
    instance = add_security_incidents(FakeInstance())
    sir = client(instance)
    assert sir.hierarchy() == ("sn_si_incident", "sm_order", "task")
    sir.hierarchy()
    assert len(instance.requests) == 3  # asked once a run


def test_without_security_incident_response_there_is_no_hierarchy():
    with pytest.raises(NotFoundError, match="no sn_si_incident table"):
        client(FakeInstance()).hierarchy()


def test_a_table_name_that_could_change_a_query_is_refused():
    with pytest.raises(InputError, match="not a ServiceNow table name"):
        client(FakeInstance()).hierarchy("task^ORname=x")


def test_fields_are_each_once_with_their_overrides_and_nearest_choices():
    found = {one.name: one for one in client(add_security_incidents(FakeInstance())).fields()}
    assert "" not in found  # the table's own record
    assert "retired" not in found  # an inactive column
    assert found["severity"].table == "sn_si_incident"
    assert found["state"].default == "javascript:x()"  # the security incident's override
    assert (found["closed_at"].read_only, found["closed_at"].mandatory) == (True, True)
    # The security incident's own state choices replace the task's.
    assert [one.label for one in found["state"].choices] == ["Draft", "Analysis", "Closed"]
    assert [one.value for one in found["contact_type"].choices] == ["siem", "email"]
    subcategories = [(one.depends_on, one.label) for one in found["subcategory"].choices]
    assert ("Phishing", "Spear phishing") in subcategories
    assert list(found) == sorted(found)


def test_security_incidents_are_the_open_ones_unless_all():
    instance = add_security_incidents(FakeInstance())
    sir = client(instance)
    assert [one.number for one in sir.security_incidents()] == ["SIR0010001"]
    every = sir.security_incidents(active_only=False)
    assert [one.number for one in every] == ["SIR0010001", "SIR0010002"]
    assert "ORDERBYDESCopened_at" in instance.requests[-1].url.replace("%5E", "^")


def test_mine_and_a_query_narrow_the_list():
    instance = add_security_incidents(FakeInstance())
    sir = client(instance)
    found = sir.security_incidents(active_only=False, mine=True, query="number=SIR0010002")
    assert found == []
    url = instance.requests[-1].url
    assert "assigned_to%3Djavascript%3Ags.getUserID%28%29" in url
    assert "number%3DSIR0010002" in url
    assert [one.number for one in sir.security_incidents(query="number=SIR0010001")] == [
        "SIR0010001"
    ]


def test_a_query_is_one_line():
    with pytest.raises(InputError, match="one line"):
        client(add_security_incidents(FakeInstance())).security_incidents(query="a=1\nb=2")


def test_open_with_finds_an_open_one_by_its_short_description():
    sir = client(add_security_incidents(FakeInstance()))
    assert sir.open_with("Port scan from the internet").number == "SIR0010001"
    assert sir.open_with("Lost laptop") is None  # closed


def test_a_reference_is_found_by_sys_id_or_display_name():
    instance = add_security_incidents(FakeInstance())
    sir = client(instance)
    assert sir.reference("sys_user_group", "Network")[1] == "Network"
    assert sir.reference("sys_user_group", GROUP_ID) == (GROUP_ID, "Security Incident Response")
    assert sir.display_field("sys_user_group") == "name"


def test_a_person_is_found_by_name_user_id_or_email():
    sir = client(add_security_incidents(FakeInstance()))
    assert sir.reference("sys_user", "bob") == (BOB_ID, "Bob Builder")
    assert sir.reference("sys_user", "ana@example.com") == (USER_ID, "Ana Analyst")
    assert sir.reference("sys_user", "Bob Builder")[0] == BOB_ID


def test_a_reference_that_finds_none_or_two_is_refused():
    sir = client(add_security_incidents(FakeInstance()))
    with pytest.raises(NotFoundError, match="no sys_user_group record is 'Nobody'"):
        sir.reference("sys_user_group", "Nobody")
    with pytest.raises(AmbiguousError, match="more than one"):
        sir.reference("sys_user_group", "Twins")


@pytest.mark.parametrize("name", ["", "  "])
def test_an_empty_name_finds_nobody(name):
    # Asked as it is, it would find the one person with no email.
    instance = add_security_incidents(FakeInstance())
    instance.tables["sys_user"].append(
        {"sys_id": "e" * 32, "name": "No Email", "user_name": "noemail", "email": ""}
    )
    with pytest.raises(NotFoundError, match="no sys_user record is"):
        client(instance).reference("sys_user", name)


def test_a_missing_table_is_not_said_to_be_security_incident_response():
    sir = client(add_security_incidents(FakeInstance()))
    with pytest.raises(NotFoundError, match="has no cmn_nowhere table") as caught:
        sir.reference("cmn_nowhere", "Here")
    assert caught.value.hint is None


def test_a_table_with_no_display_field_is_shown_by_name():
    instance = add_security_incidents(FakeInstance())
    instance.tables["sys_db_object"].append({"name": "cmn_location", "super_class.name": ""})
    assert client(instance).display_field("cmn_location") == "name"


def test_membership_is_read_from_the_group_members():
    sir = client(add_security_incidents(FakeInstance()))
    assert sir.is_member(USER_ID, GROUP_ID)
    assert not sir.is_member(BOB_ID, GROUP_ID)


def test_create_returns_the_new_security_incident():
    instance = add_security_incidents(FakeInstance())
    made = client(instance).create({"short_description": "Phish"})
    assert (made.number, made.short_description, made.active) == ("SIR0010003", "Phish", True)


def test_a_new_security_incident_without_a_sys_id_is_an_error():
    instance = add_security_incidents(FakeInstance())

    def answer(request):
        if request.method == "POST":
            return (201, {"result": {"number": "SIR1"}})
        return instance(request)

    session, _ = fake_session(answer)
    tables = TableClient.create(INSTANCE, lambda: "x", scheme="Basic", session=session)
    with pytest.raises(ApiError, match="without a sys_id"):
        SecurityIncidentClient(tables).create({"short_description": "Phish"})


def test_a_sys_id_is_32_hexadecimal_digits():
    assert is_sys_id(GROUP_ID)
    assert not is_sys_id("Network")
    assert not is_sys_id(GROUP_ID.upper())


def test_the_table_is_the_one_the_instance_feature_looks_for():
    assert TABLE == SIR_TABLE
