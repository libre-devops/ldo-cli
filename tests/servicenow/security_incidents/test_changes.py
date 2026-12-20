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
from libre_devops_helpers.core.changes import AS_ASKED, CHANGED, FAILED, TO_CHANGE
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.servicenow.auth import BasicCredential
from libre_devops_helpers.servicenow.security_incidents import (
    Asked,
    SecurityIncidentClient,
    carry_out,
    read,
)
from libre_devops_helpers.servicenow.tables import TableClient


def client(instance: FakeInstance) -> SecurityIncidentClient:
    session, _ = fake_session(instance)
    credential = BasicCredential(USERNAME, PASSWORD)
    tables = TableClient.create(INSTANCE, credential.authorization, scheme="Basic", session=session)
    return SecurityIncidentClient(tables)


def setup() -> tuple[FakeInstance, SecurityIncidentClient]:
    instance = add_security_incidents(FakeInstance())
    return instance, client(instance)


def test_a_plan_has_every_field_as_stored_and_as_shown():
    _, sir = setup()
    plan = read(
        sir,
        Asked(
            "  Phishing   email  ",
            (
                ("subcategory", "Spear phishing"),
                ("category", "phishing"),
                ("severity", "High"),
                ("assignment_group", "Security Incident Response"),
                ("assigned_to", "ana"),
            ),
        ),
    )
    assert dict(plan.body) == {
        "short_description": "Phishing email",
        "category": "Phishing",
        "severity": "1",
        "assignment_group": GROUP_ID,
        "assigned_to": USER_ID,
        "subcategory": "35",
    }
    shown = {change.field: change.after for change in plan.changes}
    assert shown["severity"] == "1 - High"
    assert shown["assigned_to"] == "Ana Analyst"
    # The category is read before the subcategory that depends on it.
    assert [change.field for change in plan.changes][-1] == "subcategory"
    assert plan.existing is None


def test_an_open_one_with_the_short_description_already_is_left_alone():
    _, sir = setup()
    plan = read(sir, Asked("Port scan from the internet", (("severity", "Low"),)))
    assert plan.existing.number == "SIR0010001"
    assert plan.changes == ()


@pytest.mark.parametrize(
    ("values", "said"),
    [
        ((("short_description", "x"),), "as the first argument"),
        ((("severty", "High"),), "no field 'severty'"),
        ((("Severity!", "High"),), "no field 'Severity!'"),
        ((("severity", "High"), ("severity", "Low")), "given twice"),
        ((("subcategory", "35"),), "depends on category"),
        ((("confidence_score", "5"),), "read only"),
        ((("assignment_group", "Security Incident Response"), ("assigned_to", "bob")), "member"),
    ],
)
def test_a_value_that_cannot_be_used_stops_the_plan(values, said):
    instance, sir = setup()
    with pytest.raises(InputError, match=said):
        read(sir, Asked("Phishing email", values))
    assert instance.inserted == []


def test_a_person_alone_or_a_group_alone_needs_no_membership():
    _, sir = setup()
    assert dict(read(sir, Asked("a", (("assigned_to", "bob"),))).body)["assigned_to"] == BOB_ID
    alone = read(sir, Asked("b", (("assignment_group", "Network"),)))
    assert "assignment_group" in alone.body


@pytest.mark.parametrize(
    ("text", "said"), [("   ", "needs a short description"), ("x" * 161, "160")]
)
def test_the_short_description_is_needed_and_no_longer_than_the_field_takes(text, said):
    _, sir = setup()
    with pytest.raises(InputError, match=said):
        read(sir, Asked(text))


def test_a_short_description_without_a_dictionary_row_has_no_limit():
    instance, sir = setup()
    instance.tables["sys_dictionary"] = [
        row for row in instance.tables["sys_dictionary"] if row["element"] != "short_description"
    ]
    assert read(sir, Asked("x" * 300)).short_description == "x" * 300


def test_without_write_nothing_is_made():
    instance, sir = setup()
    outcome, stopped, made = carry_out(sir, read(sir, Asked("Phishing email")), write=False)
    assert (outcome.result, stopped, made) == (TO_CHANGE, None, None)
    assert instance.inserted == []


def test_with_write_it_is_made_once():
    instance, sir = setup()
    outcome, stopped, made = carry_out(sir, read(sir, Asked("Phishing email")), write=True)
    assert (outcome.result, stopped, made.number) == (CHANGED, None, "SIR0010003")
    assert instance.inserted == [{"short_description": "Phishing email"}]
    again = read(sir, Asked("Phishing email"))
    outcome, _, made = carry_out(sir, again, write=True)
    assert (outcome.result, made, again.existing.number) == (AS_ASKED, None, "SIR0010003")
    assert len(instance.inserted) == 1


def test_a_refused_insert_is_failed_with_its_error():
    instance, sir = setup()
    instance.abort_inserts = "Group change validation"
    outcome, stopped, made = carry_out(sir, read(sir, Asked("Phishing email")), write=True)
    assert (outcome.result, made) == (FAILED, None)
    assert isinstance(stopped, ApiError)


def test_a_misspelt_field_is_answered_with_the_nearest_one():
    _, sir = setup()
    with pytest.raises(InputError) as caught:
        read(sir, Asked("Phishing email", (("severty", "High"),)))
    assert "did you mean 'severity'?" in (caught.value.hint or "")
    with pytest.raises(InputError) as caught:
        read(sir, Asked("Phishing email", (("zzzzzzzz", "High"),)))
    assert (caught.value.hint or "").startswith("'ldo snow sir fields' lists them")
