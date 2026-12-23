import pytest

from fakes.http import fake_session
from fakes.servicenow import INSTANCE, PASSWORD, USERNAME, FakeInstance
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.servicenow import tables as tables_module
from libre_devops_helpers.servicenow.auth import BasicCredential
from libre_devops_helpers.servicenow.tables import TableClient, condition


def client(instance: FakeInstance) -> TableClient:
    session, _ = fake_session(instance)
    credential = BasicCredential(USERNAME, PASSWORD)
    return TableClient.create(INSTANCE, credential.authorization, scheme="Basic", session=session)


def test_records_are_read_with_the_query_and_fields_asked_for():
    instance = FakeInstance()
    rows = client(instance).records("sys_user", query="user_name=ana", fields=("user_name",))
    assert rows == [{"user_name": "ana"}]
    request = instance.requests[0]
    assert request.headers["Authorization"].startswith("Basic ")
    assert "sysparm_exclude_reference_link=true" in request.url


def test_records_are_paged_until_a_short_page_or_the_limit(monkeypatch):
    instance = FakeInstance()
    instance.tables["incident"] = [{"number": f"INC{n:04}"} for n in range(7)]
    monkeypatch.setattr(tables_module, "PAGE_SIZE", 3)
    assert len(client(instance).records("incident")) == 7
    assert len(instance.requests) == 3
    assert len(client(instance).records("incident", limit=4)) == 4


def test_first_is_the_first_match_or_none():
    tables = client(FakeInstance())
    assert tables.first("sys_user", query="user_name=ana")["name"] == "Ana Analyst"
    assert tables.first("sys_user", query="user_name=nobody") is None


@pytest.mark.parametrize(
    ("setup", "hint"),
    [
        (lambda i: setattr(i, "basic_allowed", False), "snc_basic_auth_api_access"),
        (lambda i: i.denied.add("sys_user"), "lacks a role"),
        (lambda i: i.tables.pop("sys_user"), "plugin or app is not installed"),
        (lambda i: setattr(i, "hibernating", True), "hibernating"),
    ],
)
def test_the_instance_saying_no_comes_with_a_hint(setup, hint):
    instance = FakeInstance()
    setup(instance)
    with pytest.raises(ApiError) as caught:
        client(instance).records("sys_user")
    assert hint in (caught.value.hint or "")


def test_a_condition_refuses_a_value_that_would_add_conditions():
    assert condition("name", "web01") == "name=web01"
    assert condition("name", "web", "LIKE") == "nameLIKEweb"
    with pytest.raises(InputError, match="cannot be used"):
        condition("name", "web01^ORactive=true")


@pytest.mark.parametrize("value", ["javascript:gs.getUserID()", " JavaScript:alert(1)"])
def test_a_condition_refuses_a_value_the_instance_would_run_as_a_script(value):
    with pytest.raises(InputError, match="cannot be used"):
        condition("short_description", value)
    link = "a javascript: link"
    assert condition("short_description", link) == f"short_description={link}"


def test_insert_sends_the_values_once_and_returns_the_record():
    instance = FakeInstance()
    instance.tables["sn_si_incident"] = []
    record = client(instance).insert("sn_si_incident", {"short_description": "Phish"})
    assert (record["number"], record["short_description"]) == ("SIR0010001", "Phish")
    assert instance.inserted == [{"short_description": "Phish"}]
    assert instance.requests[0].method == "POST"


def test_an_insert_a_business_rule_refuses_names_the_rule():
    instance = FakeInstance()
    instance.tables["sn_si_incident"] = []
    instance.abort_inserts = "Group change validation"
    with pytest.raises(ApiError) as caught:
        client(instance).insert("sn_si_incident", {"short_description": "Phish"})
    assert "aborted by Business Rule 'Group change validation" in str(caught.value)
    assert "business rule on the instance refused it" in (caught.value.hint or "")
    assert instance.inserted == []


def test_an_insert_that_comes_back_without_a_record_is_an_error():
    def answer(request):
        return (201, {"result": "made"})

    session, _ = fake_session(answer)
    tables = TableClient.create(INSTANCE, lambda: "token", session=session)
    with pytest.raises(ApiError, match="without a result"):
        tables.insert("sn_si_incident", {"short_description": "Phish"})
