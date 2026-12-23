from dataclasses import replace
from urllib.parse import urlsplit

import pytest
import requests

from fakes.http import fake_session
from fakes.ids import SUBSCRIPTION, TENANT
from fakes.pim import (
    ME,
    NOW,
    OWNER,
    RULES,
    PimTenant,
    activated,
    asked_for,
    azure_role,
    given_back,
    query,
)
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import ApiError, LdoError, NotFoundError
from libre_devops_helpers.core.util import is_guid
from libre_devops_helpers.microsoft.pim import AzurePimClient, changes
from libre_devops_helpers.microsoft.pim.changes import Asked

SCOPE = f"/subscriptions/{SUBSCRIPTION}"


def arm_instance(role: str, *, assignment_type: str = "", ends: str | None = None, member="Direct"):
    return {
        "id": f"/providers/Microsoft.Authorization/x/{role}",
        "properties": {
            "scope": SCOPE,
            "principalId": ME,
            "memberType": member,
            "assignmentType": assignment_type,
            "startDateTime": "2026-09-01T00:00:00Z",
            "endDateTime": ends,
            "expandedProperties": {
                "principal": {"displayName": "Ana"},
                "roleDefinition": {"displayName": role},
                "scope": {"displayName": "sub-platform-dev"},
            },
        },
    }


def azure(handler):
    session, adapter = fake_session(handler)
    return AzurePimClient.create(StaticTokens(), TENANT, session=session), adapter


def test_my_azure_eligibility_is_asked_once_at_the_root_as_target():
    client, adapter = azure(
        lambda request: (200, {"value": [arm_instance("Owner", member="Group")]})
    )
    found = client.eligible()
    assert [(item.role, item.scope, item.member_type) for item in found] == [
        ("Owner", "sub-platform-dev", "Group")
    ]
    request = adapter.requests[0]
    assert (
        urlsplit(request.url).path
        == "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances"
    )
    assert query(request) == {"api-version": "2020-10-01", "$filter": "asTarget()"}


def test_someone_elses_azure_roles_are_searched_per_scope_and_deduplicated():
    reply = {"value": [arm_instance("Reader", assignment_type="Assigned")]}
    client, adapter = azure(lambda request: (200, reply))
    other = "/subscriptions/99999999-9999-9999-9999-999999999999"
    found = client.active(principal_id=ME, scopes=[SCOPE, other])
    assert len(found) == 1
    assert found[0].permanent
    assert not found[0].activated
    assert [query(r)["$filter"] for r in adapter.requests] == [f"assignedTo('{ME}')"] * 2
    assert urlsplit(adapter.requests[1].url).path.startswith(other)


def test_a_management_group_is_a_scope_to_search():
    client, adapter = azure(lambda request: (200, {"value": []}))
    group = "/providers/Microsoft.Management/managementGroups/mg-corp"
    client.eligible(principal_id=ME, scopes=[group.lstrip("/")])
    assert urlsplit(adapter.requests[0].url).path.startswith(f"{group}/providers/")


def test_a_named_principal_needs_a_real_id_and_a_scope():
    client, adapter = azure(lambda request: (200, {"value": []}))
    with pytest.raises(LdoError, match="not an object id"):
        client.eligible(principal_id="ana@example.com", scopes=[SCOPE])
    with pytest.raises(LdoError, match="not an Azure scope"):
        client.eligible(principal_id=ME, scopes=["../../evil"])
    with pytest.raises(LdoError, match="not an Azure scope"):
        client.eligible(principal_id=ME, scopes=[f"{SCOPE}/resourceGroups/../x"])
    tenant_wide = "/providers/Microsoft.Web/sites/app1"
    with pytest.raises(LdoError, match="not an Azure scope"):
        client.eligible(principal_id=ME, scopes=[tenant_wide])
    with pytest.raises(LdoError, match="at least one scope"):
        client.eligible(principal_id=ME)
    assert adapter.requests == []


def test_azure_requests_use_target_or_approver_filters():
    request_item = {
        "id": "r1",
        "properties": {
            "requestType": "SelfActivate",
            "status": "PendingApproval",
            "principalId": ME,
            "justification": "incident 42",
            "createdOn": "2026-09-24T10:00:00Z",
            "scheduleInfo": {"expiration": {"type": "AfterDuration", "duration": "PT4H"}},
            "expandedProperties": {"roleDefinition": {"displayName": "Owner"}},
        },
    }
    client, adapter = azure(lambda request: (200, {"value": [request_item]}))
    mine = client.requests()
    assert mine[0].pending
    assert (mine[0].action, mine[0].duration, mine[0].role) == ("SelfActivate", "PT4H", "Owner")
    client.requests(approver=True)
    assert [query(r)["$filter"] for r in adapter.requests] == ["asTarget()", "asApprover()"]


def test_azure_settings_find_the_role_then_read_its_effective_rules():
    def handler(request):
        if urlsplit(request.url).path.endswith("/roleDefinitions"):
            assert query(request)["$filter"] == "roleName eq 'Owner'"
            return (
                200,
                {"value": [{"id": f"{SCOPE}/providers/Microsoft.Authorization/roleDefinitions/o"}]},
            )
        return (200, {"value": [{"properties": {"effectiveRules": RULES}}]})

    client, _ = azure(handler)
    found = client.settings("Owner", SCOPE)
    assert (found.max_activation, found.requires_mfa, found.requires_approval) == (
        "PT8H",
        True,
        True,
    )
    assert found.approvers == ("Security Leads",)


def test_azure_settings_for_an_unknown_role_say_so():
    client, _ = azure(lambda request: (200, {"value": []}))
    with pytest.raises(NotFoundError, match="no Azure role is named"):
        client.settings("Nope", SCOPE)


# Activating and deactivating --------------------------------------------------------------


def pim(**areas):
    """A client on a tenant listing what ``areas`` say, and the tenant."""
    tenant = PimTenant()
    for name, items in areas.items():
        kind, area = name.split("_")
        getattr(tenant, kind)[area] = items
    session, _adapter = fake_session(tenant)
    return AzurePimClient.create(StaticTokens(), TENANT, session=session), tenant


def test_azure_roles_are_read_once_and_a_role_named_twice_is_given_once():
    reader = OWNER.replace("8e3af657", "acdd72a7")
    client, tenant = pim(eligible_azure=[azure_role(), azure_role("Reader", definition=reader)])
    found = client.standings(["Owner", " reader ", "OWNER"], f"{SCOPE}/")
    assert [(one.role, one.role_id, one.place) for one in found] == [
        ("Owner", OWNER, SCOPE),
        ("Reader", reader, SCOPE),
    ]
    assert all(one.settings is not None for one in found)
    # Each role's settings are read once, however often it is named.
    assert len([path for path in tenant.read if "roleManagementPolicyAssignments" in path]) == 2
    listed = [path for path in tenant.read if path.startswith("/providers/")]
    assert sorted(path.rsplit("/", 1)[-1] for path in listed) == [
        "roleAssignmentScheduleInstances",
        "roleAssignmentScheduleRequests",
        "roleEligibilityScheduleInstances",
    ]
    assert tenant.sent == []


def test_an_azure_role_that_would_not_be_activated_has_no_settings_read():
    client, tenant = pim(eligible_azure=[azure_role()], active_azure=[activated(azure_role())])
    assert client.standings(["Owner"], SCOPE)[0].settings is None
    assert not any("roleManagementPolicyAssignments" in path for path in tenant.read)


def test_deactivating_an_azure_role_reads_neither_requests_nor_settings():
    client, tenant = pim(eligible_azure=[azure_role()], requests_azure=[asked_for(azure_role())])
    found = client.standings(["Owner"], SCOPE, activating=False)[0]
    assert found.waiting is None
    assert found.settings is None
    assert not any("Requests" in path or "Policy" in path for path in tenant.read)


@pytest.mark.parametrize("activating", [True, False])
def test_an_azure_role_just_given_back_is_neither_held_nor_activated_again_yet(activating):
    left, requests = given_back(azure_role())
    client, tenant = pim(
        eligible_azure=[azure_role()], active_azure=[left], requests_azure=requests
    )
    found = client.standings(["Owner"], SCOPE, activating=activating)[0]
    assert found.active is None
    assert found.settings is None
    asked = Asked(reason="Change 12") if activating else Asked(activate=False)
    planned = changes.plan(found, asked, principal_id=ME, now=NOW)
    assert planned.problem == (changes.JUST_ENDED if activating else "")
    assert planned.changes == ()
    assert changes.JUST_ENDED == "deactivated too recently to be activated again"
    assert len([path for path in tenant.read if "Requests" in path]) == 1


def test_a_role_assigned_outright_elsewhere_costs_a_deactivation_no_more_reading():
    elsewhere = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-other"
    left, _requests = given_back(azure_role(scope=elsewhere))
    client, tenant = pim(active_azure=[activated(azure_role()), left])
    assert client.standings(["Owner"], SCOPE, activating=False)[0].active is not None
    assert not any("Requests" in path for path in tenant.read)


def test_a_scope_that_is_not_one_is_refused_before_anything_is_read():
    client, tenant = pim(eligible_azure=[azure_role()])
    with pytest.raises(LdoError, match="not an Azure scope"):
        client.standings(["Owner"], "sub-platform-dev")
    assert tenant.read == []


def test_an_azure_request_is_put_once_under_a_name_made_for_it():
    client, tenant = pim(eligible_azure=[azure_role()])
    standing = client.standings(["Owner"], SCOPE)[0]
    planned = changes.plan(standing, Asked(reason="Change 12"), principal_id=ME, now=NOW)
    tenant.answers = ["PendingApproval", "Provisioned"]
    assert client.change(planned) == "PendingApproval"
    assert client.change(planned) == "Provisioned"
    (method, first, body), (_method, second, _body) = tenant.sent
    prefix = f"{SCOPE}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
    assert method == "PUT"
    assert first.startswith(prefix)
    assert is_guid(first.removeprefix(prefix))
    assert body == planned.body
    assert first != second


def test_an_azure_request_names_the_api_version():
    client, _tenant = pim(eligible_azure=[azure_role()])
    session_requests = client.api._session.adapters["https://"].requests
    planned = changes.plan(
        client.standings(["Owner"], SCOPE)[0],
        Asked(reason="Change 12"),
        principal_id=ME,
        now=NOW,
    )
    client.change(planned)
    assert query(session_requests[-1]) == {"api-version": "2020-10-01"}


@pytest.mark.parametrize("failure", [(500, {}), requests.Timeout("slow")])
def test_an_azure_request_that_may_have_been_taken_is_not_sent_again(failure):
    client, tenant = pim(eligible_azure=[azure_role()], active_azure=[activated(azure_role())])
    client.api._sleep = lambda seconds: None
    standing = client.standings(["Owner"], SCOPE, activating=False)[0]
    planned = changes.plan(standing, Asked(activate=False), principal_id=ME, now=NOW)
    tenant.answers = [failure, "Provisioned"]
    with pytest.raises(ApiError):
        client.change(planned)
    assert len(tenant.sent) == 1


def test_an_azure_refusal_says_what_to_do_when_the_service_says_why():
    client, tenant = pim(eligible_azure=[azure_role()], active_azure=[activated(azure_role())])
    standing = client.standings(["Owner"], SCOPE, activating=False)[0]
    planned = changes.plan(standing, Asked(activate=False), principal_id=ME, now=NOW)
    tenant.answers = [
        (400, {"error": {"code": "ActiveDurationTooShort", "message": "The minimum is 5 minutes"}})
    ]
    with pytest.raises(ApiError) as raised:
        client.change(planned)
    assert "first five minutes" in raised.value.hint


def test_a_scope_that_came_back_as_something_else_is_never_put_to():
    client, tenant = pim(eligible_azure=[azure_role()])
    standing = client.standings(["Owner"], SCOPE)[0]
    planned = changes.plan(standing, Asked(reason="Change 12"), principal_id=ME, now=NOW)
    odd = replace(planned, standing=replace(standing, place="https://example.com/x?y"))
    with pytest.raises(LdoError, match="not an Azure scope"):
        client.change(odd)
    assert tenant.sent == []


def test_a_graph_plan_is_not_sent_through_resource_manager():
    client, tenant = pim(eligible_azure=[azure_role()])
    standing = client.standings(["Owner"], SCOPE)[0]
    planned = changes.plan(standing, Asked(reason="Change 12"), principal_id=ME, now=NOW)
    for area in ("entra", "groups"):
        with pytest.raises(ValueError, match="only an Azure role"):
            client.change(replace(planned, standing=replace(standing, area=area)))
    assert tenant.sent == []
