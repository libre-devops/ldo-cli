from dataclasses import replace
from urllib.parse import unquote, urlsplit

import pytest
import requests

from fakes.http import fake_session
from fakes.ids import TENANT
from fakes.pim import GROUP as PIM_GROUP
from fakes.pim import (
    ME,
    NOW,
    READER,
    RULES,
    SECURITY_ADMIN,
    UNIT,
    PimTenant,
    activated,
    asked_for,
    entra_role,
    group_access,
    query,
    rules,
)
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import ApiError, NotFoundError
from libre_devops_helpers.microsoft.pim import GraphPimClient, changes
from libre_devops_helpers.microsoft.pim.changes import Asked

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"

GROUP = "55555555-5555-5555-5555-555555555555"


def graph(handler):
    session, adapter = fake_session(handler)
    return GraphPimClient.create(StaticTokens(), TENANT, session=session), adapter


def graph_tenant(request):
    path = unquote(urlsplit(request.url).path)
    if path.endswith("/roleDefinitions"):
        return (200, {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]})
    if path.startswith(f"/v1.0/groups/{GROUP}"):
        return (200, {"displayName": "Platform Admins"})
    if "roleEligibilityScheduleInstances" in path:
        return (
            200,
            {
                "value": [
                    {
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "directoryScopeId": "/",
                        "memberType": "Direct",
                        "endDateTime": "2027-01-01T00:00:00Z",
                    }
                ]
            },
        )
    if "roleAssignmentScheduleInstances" in path:
        return (
            200,
            {
                "value": [
                    {
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "assignmentType": "Activated",
                        "endDateTime": "2026-09-24T18:00:00Z",
                    }
                ]
            },
        )
    if "roleAssignmentScheduleRequests" in path or "assignmentScheduleRequests" in path:
        return (
            200,
            {
                "value": [
                    {
                        "id": "r1",
                        "action": "selfActivate",
                        "status": "PendingApproval",
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "accessId": "member",
                        "groupId": GROUP,
                        "createdDateTime": "2026-09-24T09:00:00Z",
                        "justification": "change 7",
                        "scheduleInfo": {"expiration": {"duration": "PT2H"}},
                        "ticketInfo": {"ticketNumber": "CHG7"},
                    },
                    {
                        "id": "r0",
                        "action": "selfActivate",
                        "status": "Provisioned",
                        "roleDefinitionId": GLOBAL_ADMIN,
                        "createdDateTime": "2026-09-20T09:00:00Z",
                    },
                ]
            },
        )
    if "eligibilityScheduleInstances" in path or "assignmentScheduleInstances" in path:
        return (200, {"value": [{"accessId": "owner", "groupId": GROUP, "memberType": "Direct"}]})
    if path == "/v1.0/policies/roleManagementPolicyAssignments":
        return (200, {"value": [{"policy": {"rules": RULES}}]})
    raise AssertionError(f"unexpected {request.url}")


def test_my_entra_roles_use_filter_by_current_user_and_name_the_role_once():
    client, adapter = graph(graph_tenant)
    eligible = client.role_eligible()
    active = client.role_active()
    assert eligible[0].role == "Global Administrator"
    assert eligible[0].ends is not None
    assert active[0].activated
    paths = [unquote(urlsplit(r.url).path) for r in adapter.requests]
    assert paths[0].endswith(
        "/roleEligibilityScheduleInstances/filterByCurrentUser(on='principal')"
    )
    assert sum(path.endswith("/roleDefinitions") for path in paths) == 1


def test_someone_elses_entra_roles_use_a_principal_filter():
    client, adapter = graph(graph_tenant)
    client.role_eligible(principal_id=ME)
    request = next(r for r in adapter.requests if "roleEligibilityScheduleInstances" in r.url)
    assert query(request)["$filter"] == f"principalId eq '{ME}'"


def test_entra_requests_waiting_on_me_use_the_approver_filter_newest_first():
    client, adapter = graph(graph_tenant)
    found = client.role_requests(approver=True)
    assert [item.id for item in found] == ["r1", "r0"]
    assert found[0].pending
    assert (found[0].duration, found[0].ticket) == ("PT2H", "CHG7")
    assert any("filterByCurrentUser(on='approver')" in unquote(r.url) for r in adapter.requests)


def test_entra_settings_resolve_the_role_by_name_and_expand_the_rules():
    client, adapter = graph(graph_tenant)
    found = client.role_settings("global administrator")
    assert found.role == "Global Administrator"
    assert found.eligible_expiry == "permanent allowed"
    assert found.active_expiry == "P180D"
    policy = next(r for r in adapter.requests if "roleManagementPolicyAssignments" in r.url)
    assert f"roleDefinitionId eq '{GLOBAL_ADMIN}'" in query(policy)["$filter"]
    assert query(policy)["$expand"] == "policy($expand=rules)"
    with pytest.raises(NotFoundError):
        client.role_settings("Chief Unicorn Officer")


def test_group_assignments_name_the_group_and_cache_it():
    client, adapter = graph(graph_tenant)
    eligible = client.group_eligible()
    active = client.group_active()
    assert (eligible[0].role, eligible[0].scope) == ("owner", "Platform Admins")
    assert active[0].scope == "Platform Admins"
    assert sum(f"/v1.0/groups/{GROUP}" in r.url for r in adapter.requests) == 1


def test_group_requests_show_the_access_and_the_group():
    client, _ = graph(graph_tenant)
    found = client.group_requests()
    assert (found[0].role, found[0].scope) == ("member", "Platform Admins")


def test_group_settings_ask_for_members_or_owners():
    client, adapter = graph(graph_tenant)
    found = client.group_settings(GROUP, "owner")
    assert (found.area, found.role, found.scope) == ("groups", "owner", "Platform Admins")
    policy = next(r for r in adapter.requests if "roleManagementPolicyAssignments" in r.url)
    assert query(policy)["$filter"] == (
        f"scopeId eq '{GROUP}' and scopeType eq 'Group' and roleDefinitionId eq 'owner'"
    )


def test_a_group_name_that_cannot_be_read_falls_back_to_its_id():
    def handler(request):
        if "/v1.0/groups/" in request.url:
            return (403, {"error": {"code": "Forbidden"}})
        return graph_tenant(request)

    client, _ = graph(handler)
    assert client.group_eligible()[0].scope == GROUP


def test_a_request_without_a_group_never_calls_the_groups_collection():
    client, adapter = graph(graph_tenant)
    client.group_requests()
    assert not any(urlsplit(r.url).path == "/v1.0/groups/" for r in adapter.requests)


# Activating and deactivating --------------------------------------------------------------


def pim(**areas):
    """A client on a tenant listing what ``areas`` say, and the tenant."""
    tenant = PimTenant()
    for name, items in areas.items():
        kind, area = name.split("_")
        getattr(tenant, kind)[area] = items
    session, _adapter = fake_session(tenant)
    return GraphPimClient.create(StaticTokens(), TENANT, session=session), tenant


def test_roles_are_read_once_for_all_of_them_and_a_role_named_twice_is_given_once():
    client, tenant = pim(eligible_entra=[entra_role(), entra_role(SECURITY_ADMIN)])
    found = client.role_standings(
        ["Global Reader", "security administrator", READER.upper(), " Global Reader "]
    )
    assert [(one.role, one.place) for one in found] == [
        ("Global Reader", "/"),
        ("Security Administrator", "/"),
    ]
    assert all(one.settings is not None for one in found)
    # Each role's settings are read once, however often it is named.
    assert len([path for path in tenant.read if "roleManagementPolicyAssignments" in path]) == 2
    reads = [path.rsplit("/", 2)[-2] for path in tenant.read if "filterByCurrentUser" in path]
    assert sorted(reads) == [
        "roleAssignmentScheduleInstances",
        "roleAssignmentScheduleRequests",
        "roleEligibilityScheduleInstances",
    ]
    assert tenant.sent == []


def test_a_role_that_would_not_be_activated_has_no_settings_read():
    client, tenant = pim(eligible_entra=[entra_role()], active_entra=[activated(entra_role())])
    assert client.role_standings(["Global Reader"])[0].settings is None
    assert not any("roleManagementPolicyAssignments" in path for path in tenant.read)


def test_deactivating_reads_neither_requests_nor_settings():
    client, tenant = pim(eligible_entra=[entra_role()], requests_entra=[asked_for(entra_role())])
    found = client.role_standings(["Global Reader"], activating=False)[0]
    assert found.waiting is None
    assert found.settings is None
    assert not any("Requests" in path or "policies" in path for path in tenant.read)


def test_a_directory_scope_says_where_a_role_is_meant():
    client, _tenant = pim(eligible_entra=[entra_role(), entra_role(scope=UNIT)])
    found = client.role_standings(["Global Reader"], directory_scope=UNIT)
    assert [one.place for one in found] == [UNIT]


def test_a_role_nobody_has_named_so_is_not_found():
    client, _tenant = pim(eligible_entra=[entra_role()])
    with pytest.raises(NotFoundError, match="no Entra role is named 'Global Reeder'"):
        client.role_standings(["Global Reeder"])


def test_groups_are_read_once_and_a_group_named_twice_is_given_once():
    client, tenant = pim(eligible_groups=[group_access(), group_access(access="owner")])
    found = client.group_standings(["Platform Admins", PIM_GROUP, " platform admins "])
    assert [(one.role, one.scope, one.place) for one in found] == [
        ("member", "Platform Admins", PIM_GROUP)
    ]
    assert found[0].settings is not None
    assert len([path for path in tenant.read if "roleManagementPolicyAssignments" in path]) == 1
    owners = client.group_standings([PIM_GROUP], access="owner", activating=False)
    assert [(one.role, one.settings) for one in owners] == [("owner", None)]
    assert tenant.sent == []


def test_a_group_is_a_members_or_an_owners_and_nothing_else():
    client, _tenant = pim()
    with pytest.raises(ValueError, match="member or owner"):
        client.group_standings([PIM_GROUP], access="guest")


def sent_for(asked, area="entra", **areas):
    """Plan the one role for ``asked``, send it, and give what the tenant was sent."""
    client, tenant = pim(**areas)
    if area == "groups":
        standing = client.group_standings([PIM_GROUP], activating=asked.activate)[0]
    else:
        standing = client.role_standings(["Global Reader"], activating=asked.activate)[0]
    planned = changes.plan(standing, asked, principal_id=ME, now=NOW)
    return client, tenant, planned


def test_an_entra_request_is_posted_once_and_its_status_given():
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    tenant.answers = ["Granted"]
    assert client.change(planned) == "Granted"
    assert tenant.sent == [
        ("POST", "/v1.0/roleManagement/directory/roleAssignmentScheduleRequests", planned.body)
    ]


def test_a_group_request_goes_to_the_groups_own_collection():
    client, tenant, planned = sent_for(
        Asked(activate=False),
        "groups",
        eligible_groups=[group_access()],
        active_groups=[activated(group_access())],
    )
    assert client.change(planned) == "Provisioned"
    assert tenant.sent == [
        (
            "POST",
            "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests",
            planned.body,
        )
    ]


def test_a_request_answered_with_nothing_has_no_status():
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    tenant.answers = [(201, b"")]
    assert client.change(planned) == ""


@pytest.mark.parametrize("failure", [(503, {}), requests.ConnectionError("reset")])
def test_a_request_that_may_have_been_taken_is_not_sent_again(failure):
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    client.api._sleep = lambda seconds: None
    tenant.answers = [failure, "Provisioned"]
    with pytest.raises(ApiError):
        client.change(planned)
    assert len(tenant.sent) == 1


def test_a_request_the_service_did_not_take_is_sent_again():
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    client.api._sleep = lambda seconds: None
    tenant.answers = [(429, {}, {"Retry-After": "0"}), "Provisioned"]
    assert client.change(planned) == "Provisioned"
    assert len(tenant.sent) == 2


def test_a_refusal_says_what_to_do_when_the_service_says_why():
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    tenant.answers = [
        (
            400,
            {
                "error": {
                    "code": "RoleAssignmentRequestPolicyValidationFailed",
                    "message": 'The following policy rules failed: ["MfaRule"]',
                }
            },
        )
    ]
    with pytest.raises(ApiError, match="MfaRule") as raised:
        client.change(planned)
    assert "sign in again with MFA" in raised.value.hint
    assert raised.value.status == 400


def test_an_azure_plan_is_not_sent_through_graph():
    client, tenant, planned = sent_for(Asked(reason="On call"), eligible_entra=[entra_role()])
    azure = replace(planned, standing=replace(planned.standing, area="azure"))
    with pytest.raises(ValueError, match="Resource Manager"):
        client.change(azure)
    assert tenant.sent == []


def test_an_owners_settings_are_the_owners_not_the_members():
    client, _tenant = pim(
        eligible_groups=[group_access(), group_access(access="owner")],
        rules_owners=rules(longest="PT2H"),
    )
    owner = client.group_standings([PIM_GROUP], access="owner")[0]
    member = client.group_standings([PIM_GROUP])[0]
    assert owner.settings is not None
    assert member.settings is not None
    assert (owner.settings.max_activation, member.settings.max_activation) == ("PT2H", "PT8H")
