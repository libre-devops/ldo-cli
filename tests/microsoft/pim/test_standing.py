"""How one role is picked out of what the PIM APIs list for whoever is signed in."""

import pytest

from fakes.http import fake_session
from fakes.ids import OTHER_SUBSCRIPTION, TENANT
from fakes.pim import (
    GROUP,
    OTHER_GROUP,
    OWNER,
    READER,
    SCOPE,
    SECURITY_ADMIN,
    UNIT,
    PimTenant,
    activated,
    asked_for,
    azure_role,
    entra_role,
    given_back,
    group_access,
)
from fakes.tokens import StaticTokens
from libre_devops_helpers.core.errors import AmbiguousError, NotFoundError
from libre_devops_helpers.microsoft.pim import AzurePimClient, GraphPimClient
from libre_devops_helpers.microsoft.pim.standing import (
    azure_standing,
    entra_standing,
    group_standing,
    needs_settings,
)


def listed(**areas):
    """What the APIs list, as the clients read it: eligible, active and requests."""
    tenant = PimTenant()
    for name, items in areas.items():
        state, area = name.split("_")
        getattr(tenant, state)[area] = items
    session, _adapter = fake_session(tenant)
    graph = GraphPimClient.create(StaticTokens(), TENANT, session=session)
    azure = AzurePimClient.create(StaticTokens(), TENANT, session=session)
    return graph, azure


def entra(role=READER, name="Global Reader", *, scope=None, **areas):
    graph, _azure = listed(**areas)
    return entra_standing(
        role,
        name,
        eligible=graph.role_eligible(),
        active=graph.role_active(),
        requests=graph.role_requests(),
        directory_scope=scope,
    )


def group(name="Platform Admins", access="member", **areas):
    graph, _azure = listed(**areas)
    return group_standing(
        name,
        access,
        eligible=graph.group_eligible(),
        active=graph.group_active(),
        requests=graph.group_requests(),
    )


def azure(role="Owner", scope=SCOPE, **areas):
    _graph, client = listed(**areas)
    return azure_standing(
        role,
        scope,
        eligible=client.eligible(),
        active=client.active(),
        requests=client.requests(),
    )


# Entra roles ------------------------------------------------------------------------------


def test_an_eligible_entra_role_stands_at_its_directory_scope():
    found = entra(eligible_entra=[entra_role()])
    assert (found.area, found.role, found.scope, found.role_id, found.place) == (
        "entra",
        "Global Reader",
        "/",
        READER,
        "/",
    )
    assert found.eligible is not None
    assert found.active is None
    assert found.waiting is None
    assert needs_settings(found)


def test_a_role_with_no_directory_scope_given_is_at_the_whole_directory():
    found = entra(eligible_entra=[entra_role(directoryScopeId=None)])
    assert found.place == "/"


def test_an_active_entra_role_is_found_with_how_it_is_held():
    found = entra(eligible_entra=[entra_role()], active_entra=[activated(entra_role())])
    assert found.active is not None
    assert found.active.activated
    assert not needs_settings(found)


def test_a_role_held_both_ways_is_held_by_activation_which_can_be_undone():
    outright = entra_role(assignmentType="Assigned")
    found = entra(active_entra=[outright, activated(entra_role())])
    assert found.active.activated
    assert found.eligible is None


def test_a_role_assigned_outright_is_active_but_not_activated():
    found = entra(active_entra=[entra_role(assignmentType="Assigned")])
    assert found.active is not None
    assert not found.active.activated


def test_another_role_of_mine_is_not_this_one():
    with pytest.raises(NotFoundError, match="neither hold nor can activate the Entra role"):
        entra(eligible_entra=[entra_role(SECURITY_ADMIN)])


def test_a_role_id_is_matched_whatever_its_case():
    found = entra(READER.upper(), eligible_entra=[entra_role()])
    assert found.eligible is not None


def test_a_role_at_two_directory_scopes_needs_one_named():
    both = [entra_role(), entra_role(scope=UNIT)]
    with pytest.raises(AmbiguousError, match="2 directory scopes") as raised:
        entra(eligible_entra=both)
    assert raised.value.hint == f"say which with --directory-scope: /, {UNIT}"
    found = entra(scope=UNIT.upper(), eligible_entra=both)
    assert found.place == UNIT
    assert found.eligible.raw["directoryScopeId"] == UNIT


def test_a_directory_scope_the_role_is_not_mine_at_is_refused_saying_where_it_is():
    with pytest.raises(NotFoundError, match=f"Global Reader at {UNIT}") as raised:
        entra(scope=f" {UNIT} ", eligible_entra=[entra_role()])
    assert raised.value.hint == "it is yours at: /"


def test_a_directory_scope_for_a_role_that_is_not_mine_anywhere_says_to_list_them():
    with pytest.raises(NotFoundError) as raised:
        entra(scope=UNIT, eligible_entra=[])
    assert "eligible command" in raised.value.hint


def test_active_at_one_scope_is_not_active_at_another():
    found = entra(
        scope="/",
        eligible_entra=[entra_role()],
        active_entra=[activated(entra_role(scope=UNIT))],
    )
    assert found.active is None


@pytest.mark.parametrize(
    ("request_", "waits"),
    [
        (asked_for(entra_role()), True),
        (asked_for(entra_role(), status="Provisioned"), False),
        (asked_for(entra_role(), action="adminAssign"), False),
        (asked_for(entra_role(), action="selfDeactivate"), False),
        (asked_for(entra_role(SECURITY_ADMIN)), False),
        (asked_for(entra_role(scope=UNIT)), False),
        (asked_for(entra_role(), action="SELFACTIVATE", status="pendingapproval"), True),
    ],
    ids=["waiting", "done", "an assignment", "a deactivation", "other role", "other scope", "case"],
)
def test_only_my_own_waiting_activation_of_this_role_here_counts(request_, waits):
    found = entra(eligible_entra=[entra_role()], requests_entra=[request_])
    assert (found.waiting is not None) is waits
    assert needs_settings(found) is not waits


# Groups -----------------------------------------------------------------------------------


def test_a_group_is_found_by_its_name_or_its_id():
    by_name = group("platform admins", eligible_groups=[group_access()])
    by_id = group(GROUP.upper(), eligible_groups=[group_access()])
    assert by_name == by_id
    assert (by_name.area, by_name.role, by_name.scope, by_name.role_id, by_name.place) == (
        "groups",
        "member",
        "Platform Admins",
        "member",
        GROUP,
    )


def test_membership_and_ownership_are_different_things():
    mine = [group_access(access="owner")]
    assert group(access="owner", eligible_groups=mine).role == "owner"
    with pytest.raises(NotFoundError, match="not a member of a group 'Platform Admins'") as raised:
        group(eligible_groups=mine)
    assert "--owner" in raised.value.hint


def test_not_being_an_owner_says_an_owner():
    with pytest.raises(NotFoundError, match="not an owner of a group"):
        group(access="owner", eligible_groups=[group_access()])


def test_two_groups_of_one_name_need_an_id():
    both = [group_access(), group_access(OTHER_GROUP)]
    with pytest.raises(AmbiguousError, match="2 of your groups are named") as raised:
        group(eligible_groups=both)
    assert raised.value.hint == f"give the group's object id: {GROUP}, {OTHER_GROUP}"
    assert group(OTHER_GROUP, eligible_groups=both).place == OTHER_GROUP


def test_a_group_membership_active_and_waiting():
    found = group(
        eligible_groups=[group_access()],
        active_groups=[activated(group_access())],
        requests_groups=[asked_for(group_access())],
    )
    assert found.active.activated
    assert found.waiting is not None


@pytest.mark.parametrize(
    "request_",
    [asked_for(group_access(access="owner")), asked_for(group_access(OTHER_GROUP))],
    ids=["ownership", "another group"],
)
def test_a_request_for_something_else_of_a_group_is_not_this_one(request_):
    found = group(eligible_groups=[group_access()], requests_groups=[request_])
    assert found.waiting is None


# Azure roles ------------------------------------------------------------------------------


def test_an_azure_role_stands_at_the_scope_asked_for():
    found = azure("owner", SCOPE.upper(), eligible_azure=[azure_role()])
    assert (found.area, found.role, found.scope, found.role_id, found.place) == (
        "azure",
        "Owner",
        "sub-platform-dev",
        OWNER,
        SCOPE,
    )
    assert needs_settings(found)


def test_an_azure_role_elsewhere_is_refused_saying_where_it_is():
    elsewhere = f"/subscriptions/{OTHER_SUBSCRIPTION}"
    with pytest.raises(NotFoundError, match=f"Owner at {elsewhere}") as raised:
        azure(scope=elsewhere, eligible_azure=[azure_role()])
    assert raised.value.hint == f"it is yours at: {SCOPE}"


def test_an_azure_role_that_is_not_mine_at_all_says_to_list_them():
    with pytest.raises(NotFoundError) as raised:
        azure("Contributor", eligible_azure=[azure_role()])
    assert "eligible command" in raised.value.hint


def test_an_azure_role_active_and_waiting_by_its_definition_and_scope():
    other = OWNER.replace("8e3af657", "00000000")
    found = azure(
        eligible_azure=[azure_role()],
        active_azure=[activated(azure_role()), activated(azure_role(definition=other))],
        requests_azure=[asked_for(azure_role())],
    )
    assert found.active.raw["properties"]["roleDefinitionId"] == OWNER
    assert found.waiting is not None


@pytest.mark.parametrize(
    "request_",
    [
        asked_for(azure_role(definition=OWNER.replace("8e3af657", "00000000"))),
        asked_for(azure_role(scope=f"/subscriptions/{OTHER_SUBSCRIPTION}")),
        asked_for(azure_role(), status="Provisioned"),
        asked_for(azure_role(), action="SelfDeactivate"),
    ],
    ids=["another role", "another scope", "done", "a deactivation"],
)
def test_an_azure_request_for_something_else_is_not_this_one(request_):
    found = azure(eligible_azure=[azure_role()], requests_azure=[request_])
    assert found.waiting is None


def test_a_hint_names_ten_places_and_says_there_are_more():
    units = [entra_role(scope=f"/administrativeUnits/{number}") for number in range(12)]
    with pytest.raises(AmbiguousError) as raised:
        entra(eligible_entra=units)
    assert raised.value.hint.endswith("/administrativeUnits/9, ...")
    assert "/administrativeUnits/10" not in raised.value.hint


def test_a_role_is_called_by_its_name_and_a_group_by_what_one_is_of_it():
    assert entra(eligible_entra=[entra_role()]).name == "Global Reader"
    assert azure(eligible_azure=[azure_role()]).name == "Owner"
    assert group(eligible_groups=[group_access()]).name == "member of Platform Admins"
    owned = group(access="owner", eligible_groups=[group_access(access="owner")])
    assert owned.name == "owner of Platform Admins"


def test_a_group_whose_name_cannot_be_read_is_found_by_its_id():
    with pytest.raises(NotFoundError) as raised:
        group("Some other group", eligible_groups=[group_access()])
    assert "give a group's object id" in raised.value.hint


def test_an_azure_role_is_one_role_whatever_scope_its_definition_is_written_under():
    tenant_wide = "/providers/Microsoft.Authorization/roleDefinitions/" + OWNER.rsplit("/", 1)[-1]
    held = activated(azure_role(definition=tenant_wide.upper()))
    found = azure(eligible_azure=[azure_role()], active_azure=[held])
    assert found.role_id == OWNER
    assert found.active is not None
    asked = asked_for(azure_role(definition=tenant_wide))
    assert azure(eligible_azure=[azure_role()], requests_azure=[asked]).waiting is not None


def test_two_azure_roles_of_one_name_are_not_taken_for_one():
    other = OWNER.replace("8e3af657", "acdd72a7")
    held = activated(azure_role(definition=other))
    found = azure(eligible_azure=[azure_role()], active_azure=[held])
    assert found.eligible is not None
    assert found.active is None
    asked = asked_for(azure_role(definition=other))
    assert azure(eligible_azure=[azure_role()], requests_azure=[asked]).waiting is None


def test_a_definition_that_is_not_an_id_is_compared_as_it_is():
    held = activated(azure_role(definition="owner"))
    found = azure(eligible_azure=[azure_role(definition="Owner")], active_azure=[held])
    assert found.active is not None
    other = activated(azure_role(definition="reader"))
    found = azure(eligible_azure=[azure_role(definition="Owner")], active_azure=[other])
    assert found.active is None


def test_a_name_and_a_scope_are_matched_whatever_the_space_around_them():
    found = azure(" Owner ", f" {SCOPE} ", eligible_azure=[azure_role()])
    assert (found.role, found.place) == ("Owner", SCOPE)


# A role that was given back a moment ago ---------------------------------------------------


def test_an_azure_role_just_given_back_is_not_held_though_it_is_still_listed():
    left, requests = given_back(azure_role())
    found = azure(eligible_azure=[azure_role()], active_azure=[left], requests_azure=requests)
    assert found.active is None
    assert found.eligible is not None
    assert found.given_back
    assert not needs_settings(found)


def test_an_azure_role_given_back_and_activated_since_is_held():
    left, requests = given_back(azure_role())
    again = {**activated(azure_role(), since="2026-09-24T09:59:00Z"), "id": "again"}
    found = azure(active_azure=[left, again], requests_azure=requests)
    assert found.active is not None
    assert found.active.activated
    assert not found.given_back


def test_the_starts_of_an_activation_and_its_role_may_be_a_moment_apart():
    left, requests = given_back(azure_role(), since="2026-09-24T09:00:00.44Z")
    requests[0]["properties"]["scheduleInfo"]["startDateTime"] = "2026-09-24T09:00:01.4464317Z"
    assert azure(active_azure=[left], requests_azure=requests).active is None


@pytest.mark.parametrize(
    ("why", "change"),
    [
        ("it was assigned before the activation", {"since": "2026-01-01T00:00:00Z"}),
        ("the deactivation was refused", {"status": "Failed"}),
        ("the deactivation came before it", {"ended": "2026-09-24T08:00:00Z"}),
        ("no deactivation was asked for", {"requests": 1}),
        ("the requests are another role's", {"definition": OWNER.replace("8e3af657", "11111111")}),
        ("the requests are at another scope", {"scope": f"/subscriptions/{OTHER_SUBSCRIPTION}"}),
        ("no requests were read", {"requests": 0}),
    ],
)
def test_an_azure_role_assigned_outright_is_held_whatever_was_activated_beside_it(why, change):
    left, requests = given_back(azure_role())
    if "since" in change:
        left["properties"]["startDateTime"] = change["since"]
    if "status" in change:
        requests[1]["properties"]["status"] = change["status"]
    if "ended" in change:
        requests[1]["properties"]["createdOn"] = change["ended"]
    for request in requests:
        request["properties"]["roleDefinitionId"] = change.get("definition", OWNER)
        request["properties"]["scope"] = change.get("scope", SCOPE)
    found = azure(active_azure=[left], requests_azure=requests[: change.get("requests", 2)])
    assert found.active is not None, why
    assert not found.active.activated
    assert not found.given_back
