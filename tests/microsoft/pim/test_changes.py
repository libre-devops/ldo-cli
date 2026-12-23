"""Planning the request that activates or deactivates a role, and carrying plans out."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from fakes.http import fake_session
from fakes.ids import TENANT
from fakes.pim import (
    ELIGIBILITY,
    GROUP,
    ME,
    NOW,
    OWNER,
    READER,
    RULES,
    SCOPE,
    PimTenant,
    activated,
    asked_for,
    azure_role,
    entra_role,
    group_access,
    rules,
)
from fakes.tokens import StaticTokens, graph_claims, make_jwt
from libre_devops_helpers.core.changes import Change
from libre_devops_helpers.core.errors import (
    ApiError,
    ConfigError,
    InputError,
    NotFoundError,
)
from libre_devops_helpers.microsoft.pim import AzurePimClient, GraphPimClient, changes
from libre_devops_helpers.microsoft.pim.changes import Asked, Plan
from libre_devops_helpers.microsoft.tokens import decode_token

WHY = Asked(reason="Reviewing sign-in logs")
OFF = Asked(activate=False)
STARTS = {"startDateTime": "2026-09-24T10:00:00Z"}


def tenant(**areas) -> PimTenant:
    """A tenant listing what ``areas`` say: ``eligible_entra=[...]``, ``rules_azure=[...]``."""
    found = PimTenant()
    for name, items in areas.items():
        kind, area = name.split("_")
        getattr(found, kind)[area] = items
    return found


def standing(area="entra", *, activating=True, access="member", **areas):
    """How the one role each test is about stands, read as the clients read it."""
    session, _adapter = fake_session(tenant(**areas))
    if area == "azure":
        azure = AzurePimClient.create(StaticTokens(), TENANT, session=session)
        return azure.standings(["Owner"], SCOPE, activating=activating)[0]
    graph = GraphPimClient.create(StaticTokens(), TENANT, session=session)
    if area == "groups":
        return graph.group_standings([GROUP], access=access, activating=activating)[0]
    return graph.role_standings(["Global Reader"], activating=activating)[0]


def planned(asked=WHY, area="entra", *, now=NOW, me=ME, **areas) -> Plan:
    one = standing(area, activating=asked.activate, **areas)
    return changes.plan(one, asked, principal_id=me, now=now)


def lasting(span: str, kind: str = "AfterDuration") -> dict:
    return {"scheduleInfo": {**STARTS, "expiration": {"type": kind, "duration": span}}}


# How long ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "minutes"),
    [
        ("8h", 480),
        (" 30m ", 30),
        ("1h30m", 90),
        ("1h 30m", 90),
        ("PT8H", 480),
        ("pt90m", 90),
        ("PT1H30M", 90),
        ("P1D", 1440),
        ("90s", 1.5),
    ],
)
def test_a_duration_is_read_as_people_give_it_or_as_the_settings_show_it(text, minutes):
    assert changes.duration(text) == timedelta(minutes=minutes)


@pytest.mark.parametrize("text", ["8", " 30 ", "soon", "P", "PT", "0h", "8 hours", ""])
def test_a_duration_that_is_not_one_is_refused(text):
    with pytest.raises(InputError):
        changes.duration(text)


def test_a_bare_number_is_refused_for_its_unit_not_read_as_seconds():
    with pytest.raises(InputError, match="'8' has no unit") as raised:
        changes.duration("8")
    assert raised.value.hint == "use e.g. 8h, 30m or 1h30m"


# What is asked ----------------------------------------------------------------------------


def test_what_is_asked_is_trimmed():
    asked = Asked(reason="  On call  ", ticket=" CHG7 ", ticket_system=" ServiceNow ")
    assert changes.check(asked) == Asked(
        reason="On call", ticket="CHG7", ticket_system="ServiceNow"
    )


@pytest.mark.parametrize(
    ("asked", "message"),
    [
        (Asked(), "an activation says why"),
        (Asked(reason="   "), "an activation says why"),
        (Asked(reason="one\ntwo"), "a reason is one line of text"),
        (Asked(reason="x", ticket="a\tb"), "a ticket's number is one line of text"),
        (Asked(reason="x", ticket="1", ticket_system="a\x00b"), "a ticket system's name is one"),
        (Asked(reason="x", ticket_system="ServiceNow"), "only with the ticket's number"),
        (Asked(reason="x", duration=timedelta(seconds=90)), "whole minutes"),
        (Asked(reason="x", duration=timedelta(seconds=30)), "whole minutes"),
        (Asked(reason="x", duration=timedelta(0)), "whole minutes"),
        (Asked(reason="x", duration=timedelta(minutes=-5)), "whole minutes"),
        (Asked(activate=False, reason="x"), "only an activation takes"),
        (Asked(activate=False, duration=timedelta(hours=1)), "only an activation takes"),
        (Asked(activate=False, ticket="CHG7"), "only an activation takes"),
    ],
    ids=[
        "no reason",
        "a blank reason",
        "two lines",
        "a tab in a ticket",
        "a control in a system",
        "a system alone",
        "seconds over",
        "under a minute",
        "no time",
        "less than none",
        "a reason to stop",
        "a time to stop",
        "a ticket to stop",
    ],
)
def test_what_cannot_be_asked_is_refused(asked, message):
    with pytest.raises(InputError, match=message):
        changes.check(asked)


def test_a_deactivation_and_a_one_minute_activation_can_be_asked():
    assert changes.check(OFF) == OFF
    short = Asked(reason="x", duration=timedelta(minutes=1))
    assert changes.check(short) == short


# Who is signed in -------------------------------------------------------------------------


def test_the_principal_is_the_object_id_of_whoever_the_token_is_for():
    token = decode_token(make_jwt(graph_claims(oid=ME)))
    assert changes.principal(token) == ME
    shouted = decode_token(make_jwt(graph_claims(oid=" ABCDEF12-3456-7890-ABCD-EF1234567890 ")))
    assert changes.principal(shouted) == "abcdef12-3456-7890-abcd-ef1234567890"


@pytest.mark.parametrize(
    ("claims", "message"),
    [
        ({"oid": ME, "idtyp": "app"}, "signs in as an app"),
        ({"oid": ME, "scp": None, "roles": ["Directory.Read.All"]}, "signs in as an app"),
        ({}, "does not say who it is for"),
        ({"oid": "ana@example.com"}, "does not say who it is for"),
        ({"oid": 7}, "does not say who it is for"),
    ],
    ids=["an app by its type", "an app by its roles", "no id", "a name", "a number"],
)
def test_a_token_that_is_nobodys_to_activate_roles_with_is_refused(claims, message):
    token = decode_token(make_jwt(graph_claims(**claims)))
    with pytest.raises(ConfigError, match=message) as raised:
        changes.principal(token)
    assert raised.value.hint == "use a profile that signs in as you"


# Activating -------------------------------------------------------------------------------


def test_an_entra_role_is_activated_as_the_reference_shows():
    found = planned(eligible_entra=[entra_role()])
    assert found.changes == (
        Change("state", "eligible", "active"),
        Change("duration", None, "PT8H"),
    )
    assert found.body == {
        "action": "selfActivate",
        "principalId": ME,
        "roleDefinitionId": READER,
        "directoryScopeId": "/",
        "justification": "Reviewing sign-in logs",
        **lasting("PT8H"),
    }
    assert found.problem == ""
    assert found.notes == ()


def test_a_group_is_activated_as_the_reference_shows():
    found = planned(area="groups", eligible_groups=[group_access()])
    assert found.body == {
        "accessId": "member",
        "principalId": ME,
        "groupId": GROUP,
        "action": "selfActivate",
        "justification": "Reviewing sign-in logs",
        **lasting("PT8H", "afterDuration"),
    }


def test_ownership_of_a_group_is_asked_for_as_owner():
    one = standing("groups", access="owner", eligible_groups=[group_access(access="owner")])
    assert changes.plan(one, WHY, principal_id=ME, now=NOW).body["accessId"] == "owner"


def test_an_azure_role_is_activated_as_the_reference_shows():
    found = planned(area="azure", eligible_azure=[azure_role()])
    assert found.body == {
        "properties": {
            "principalId": ME,
            "roleDefinitionId": OWNER,
            "requestType": "SelfActivate",
            "linkedRoleEligibilityScheduleId": ELIGIBILITY,
            "justification": "Reviewing sign-in logs",
            **lasting("PT8H"),
        }
    }


def test_an_eligibility_given_with_a_condition_is_activated_with_it():
    role = azure_role(condition="@Resource[x] StringEquals 'y'", conditionVersion="2.0")
    properties = planned(area="azure", eligible_azure=[role]).body["properties"]
    assert properties["condition"] == "@Resource[x] StringEquals 'y'"
    assert properties["conditionVersion"] == "2.0"


def test_an_eligibility_named_by_its_id_alone_is_linked_by_it():
    role = azure_role(roleEligibilityScheduleId=ELIGIBILITY.upper())
    properties = planned(area="azure", eligible_azure=[role]).body["properties"]
    assert properties["linkedRoleEligibilityScheduleId"] == ELIGIBILITY


@pytest.mark.parametrize("given", ["", "not-an-id", "/subscriptions/x/resourceGroups/rg"])
def test_an_azure_role_that_does_not_say_its_eligibility_cannot_be_asked_for(given):
    role = azure_role(roleEligibilityScheduleId=given)
    with pytest.raises(ApiError, match="did not say which eligibility Owner comes from"):
        planned(area="azure", eligible_azure=[role])


@pytest.mark.parametrize(
    ("asked", "info"),
    [
        (replace(WHY, ticket="CHG7"), {"ticketNumber": "CHG7"}),
        (
            replace(WHY, ticket="CHG7", ticket_system="ServiceNow"),
            {"ticketNumber": "CHG7", "ticketSystem": "ServiceNow"},
        ),
    ],
    ids=["a number", "a number and its system"],
)
@pytest.mark.parametrize("area", ["entra", "groups", "azure"])
def test_a_ticket_goes_with_the_request(asked, info, area):
    listed = {
        "eligible_entra": [entra_role()],
        "eligible_groups": [group_access()],
        "eligible_azure": [azure_role()],
    }
    body = planned(asked, area, **listed).body
    assert body.get("properties", body)["ticketInfo"] == info


def test_no_ticket_sends_none():
    assert "ticketInfo" not in planned(eligible_entra=[entra_role()]).body


@pytest.mark.parametrize(
    ("span", "written"),
    [
        (timedelta(hours=2), "PT2H"),
        (timedelta(minutes=90), "PT1H30M"),
        (timedelta(minutes=30), "PT30M"),
        (timedelta(hours=8), "PT8H"),
    ],
)
def test_a_role_is_active_for_as_long_as_asked_within_its_longest(span, written):
    found = planned(replace(WHY, duration=span), eligible_entra=[entra_role()])
    assert found.changes[1] == Change("duration", None, written)
    assert found.body["scheduleInfo"]["expiration"]["duration"] == written


def test_longer_than_the_role_allows_is_refused_before_anything_is_sent():
    asked = replace(WHY, duration=timedelta(hours=8, minutes=1))
    with pytest.raises(InputError, match="Global Reader can be active for 8h at most") as raised:
        planned(asked, eligible_entra=[entra_role()])
    assert "--for" in raised.value.hint


def test_the_longest_a_role_allows_in_days_is_sent_in_hours():
    found = planned(eligible_entra=[entra_role()], rules_entra=rules(longest="P1D"))
    assert found.changes[1].after == "PT24H"


@pytest.mark.parametrize("longest", ["", "PT", "P", "soon"])
def test_settings_that_do_not_say_how_long_need_it_said(longest):
    listed = {"eligible_entra": [entra_role()], "rules_entra": rules(longest=longest)}
    with pytest.raises(InputError, match="do not say how long") as raised:
        planned(**listed)
    assert raised.value.hint == "say how long with --for"
    found = planned(replace(WHY, duration=timedelta(hours=30)), **listed)
    assert found.changes[1].after == "PT30H"


def test_a_role_that_wants_a_ticket_is_not_asked_for_without_one():
    listed = {
        "eligible_entra": [entra_role()],
        "rules_entra": rules(enabled=["Justification", "Ticketing"]),
    }
    with pytest.raises(InputError, match="Global Reader wants a ticket") as raised:
        planned(**listed)
    assert raised.value.hint == "give its number with --ticket"
    assert planned(replace(WHY, ticket="CHG7"), **listed).changes


def test_a_role_active_already_is_left_alone_whatever_its_settings_ask():
    found = planned(
        eligible_entra=[entra_role()],
        active_entra=[activated(entra_role())],
        rules_entra=rules(enabled=["Ticketing"]),
    )
    assert found == Plan(found.standing)
    assert found.standing.settings is None


def test_a_role_held_outright_is_active_already_too():
    found = planned(active_entra=[entra_role(assignmentType="Assigned")])
    assert found.changes == ()
    assert found.problem == ""


def test_a_role_whose_request_waits_is_not_asked_for_again():
    found = planned(eligible_entra=[entra_role()], requests_entra=[asked_for(entra_role())])
    assert found.changes == ()
    assert found.body == {}
    assert found.problem == changes.WAITING == "waiting for approval"


def test_what_the_service_will_check_is_said_before_the_request_goes():
    found = planned(eligible_entra=[entra_role()], rules_entra=RULES)
    assert found.notes == (
        "Global Reader needs approval by Security Leads: the request waits for it",
        "Global Reader needs MFA: if the request is refused, sign in again with MFA",
        "Global Reader asks for the authentication context c1, which cannot be given from "
        "here: if the request is refused, activate it in the portal",
    )


def test_approval_with_nobody_named_says_only_that_it_is_needed():
    listed = rules(approval=True)
    listed[2]["setting"]["approvalStages"] = []
    found = planned(eligible_entra=[entra_role()], rules_entra=listed)
    assert found.notes == ("Global Reader needs approval: the request waits for it",)


def test_the_start_is_sent_in_utc_wherever_the_clock_is():
    there = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    found = planned(now=there, eligible_entra=[entra_role()])
    assert found.body["scheduleInfo"]["startDateTime"] == "2026-09-24T10:00:00Z"


def test_the_principal_is_sent_as_an_object_id_or_not_at_all():
    assert planned(me=ME.upper(), eligible_entra=[entra_role()]).body["principalId"] == ME
    with pytest.raises(InputError, match="not an object id"):
        planned(me="ana@example.com", eligible_entra=[entra_role()])


def test_a_role_that_is_nobodys_cannot_be_planned_for():
    one = standing(eligible_entra=[entra_role()])
    with pytest.raises(NotFoundError, match="neither hold nor can activate Global Reader"):
        changes.plan(replace(one, eligible=None), WHY, principal_id=ME, now=NOW)
    with pytest.raises(NotFoundError):
        changes.plan(replace(one, eligible=None), OFF, principal_id=ME, now=NOW)


def test_an_activation_is_planned_with_the_settings_read():
    one = standing(activating=False, eligible_entra=[entra_role()])
    with pytest.raises(ValueError, match="settings read"):
        changes.plan(one, WHY, principal_id=ME, now=NOW)


def test_what_is_asked_is_checked_before_anything_is_planned():
    with pytest.raises(InputError, match="an activation says why"):
        planned(Asked(), eligible_entra=[entra_role()])


# Deactivating -----------------------------------------------------------------------------


def test_an_entra_role_is_deactivated_by_its_definition_and_scope():
    found = planned(OFF, eligible_entra=[entra_role()], active_entra=[activated(entra_role())])
    assert found.changes == (Change("state", "active", "eligible"),)
    assert found.body == {
        "action": "selfDeactivate",
        "principalId": ME,
        "roleDefinitionId": READER,
        "directoryScopeId": "/",
    }
    assert found.notes == ()


def test_a_group_is_deactivated_by_its_id_and_access():
    found = planned(
        OFF,
        "groups",
        eligible_groups=[group_access()],
        active_groups=[activated(group_access())],
    )
    assert found.body == {
        "accessId": "member",
        "principalId": ME,
        "groupId": GROUP,
        "action": "selfDeactivate",
    }


def test_an_azure_role_is_deactivated_by_the_eligibility_it_came_from():
    found = planned(
        OFF, "azure", eligible_azure=[azure_role()], active_azure=[activated(azure_role())]
    )
    assert found.body == {
        "properties": {
            "principalId": ME,
            "roleDefinitionId": OWNER,
            "requestType": "SelfDeactivate",
            "linkedRoleEligibilityScheduleId": ELIGIBILITY,
        }
    }


def test_an_azure_role_no_longer_listed_as_eligible_links_by_what_the_active_one_says():
    other = "0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a"
    active = activated(
        azure_role(
            roleEligibilityScheduleId="",
            linkedRoleEligibilityScheduleId=f"{SCOPE}/providers/Microsoft.Authorization"
            f"/roleEligibilitySchedules/{other}",
        )
    )
    found = planned(OFF, "azure", active_azure=[active])
    assert found.body["properties"]["linkedRoleEligibilityScheduleId"] == other


def test_a_role_that_is_not_active_is_as_asked_already():
    found = planned(OFF, eligible_entra=[entra_role()])
    assert found == Plan(found.standing)


def test_a_role_assigned_outright_cannot_be_deactivated():
    found = planned(OFF, active_entra=[entra_role(assignmentType="Assigned")])
    assert found.changes == ()
    assert found.body == {}
    assert found.problem == changes.STANDING == "assigned outright, not activated"


@pytest.mark.parametrize(
    ("since", "goes"),
    [
        ("2026-09-24T09:55:01Z", False),
        ("2026-09-24T09:55:00Z", True),
        ("2026-09-24T09:00:00Z", True),
        ("2026-09-24T10:30:00Z", False),
        (None, True),
    ],
    ids=["a second short", "five minutes to the second", "an hour", "not yet begun", "not said"],
)
def test_a_role_is_not_deactivated_in_its_first_five_minutes(since, goes):
    active = activated(entra_role(), since=since)
    found = planned(OFF, eligible_entra=[entra_role()], active_entra=[active])
    assert bool(found.changes) is goes
    assert found.problem == ("" if goes else "activated less than five minutes ago")


# Carrying plans out -----------------------------------------------------------------------


class Client:
    """Takes each request and answers with the next status it was given."""

    def __init__(self, *statuses) -> None:
        self.statuses = list(statuses)
        self.sent: list[Plan] = []

    def change(self, plan: Plan) -> str:
        self.sent.append(plan)
        status = self.statuses.pop(0) if self.statuses else "Provisioned"
        if isinstance(status, Exception):
            raise status
        return status


def three() -> list[Plan]:
    """A role to activate, one active already, and a group to activate."""
    return [
        planned(eligible_entra=[entra_role()]),
        planned(eligible_entra=[entra_role()], active_entra=[activated(entra_role())]),
        planned(area="groups", eligible_groups=[group_access()]),
    ]


def test_nothing_is_sent_without_write():
    client = Client()
    outcomes, stopped = changes.carry_out(client, three(), write=False)
    assert [outcome.result for outcome in outcomes] == [
        "to change",
        "as asked already",
        "to change",
    ]
    assert stopped is None
    assert client.sent == []


def test_each_plan_with_a_change_is_sent_once_in_order():
    client = Client("Provisioned", "Granted")
    plans = three()
    outcomes, stopped = changes.carry_out(client, plans, write=True)
    assert [outcome.result for outcome in outcomes] == ["changed", "as asked already", "changed"]
    assert stopped is None
    assert client.sent == [plans[0], plans[2]]
    assert [outcome.plan for outcome in outcomes] == plans


@pytest.mark.parametrize("status", ["PendingApproval", "pendingapproval", "PendingAdminDecision"])
def test_a_request_that_comes_back_waiting_is_said_to_wait(status):
    client = Client(status)
    outcomes, stopped = changes.carry_out(client, three(), write=True)
    assert [outcome.result for outcome in outcomes] == [
        "waiting for approval",
        "as asked already",
        "changed",
    ]
    assert stopped is None


@pytest.mark.parametrize(
    "status", ["", "Accepted", "PendingProvisioning", "ScheduleCreated", "AdminApproved"]
)
def test_a_request_taken_and_on_its_way_is_changed(status):
    outcomes, _stopped = changes.carry_out(Client(status), three()[:1], write=True)
    assert outcomes[0].result == "changed"


@pytest.mark.parametrize(
    "status",
    [
        "Denied",
        "AdminDenied",
        "Failed",
        "FailedAsResourceIsLocked",
        "Canceled",
        "Revoked",
        "TimedOut",
        "Invalid",
        "denied",
    ],
)
def test_a_request_that_comes_back_refused_is_a_failure_and_stops_the_rest(status):
    client = Client(status)
    outcomes, stopped = changes.carry_out(client, three(), write=True)
    assert [outcome.result for outcome in outcomes] == [
        "failed",
        "as asked already",
        "not attempted",
    ]
    assert isinstance(stopped, ApiError)
    assert str(stopped) == f"the request for Global Reader came back {status}"
    assert len(client.sent) == 1


def test_a_deactivation_that_comes_back_revoked_is_done():
    off = planned(OFF, active_entra=[activated(entra_role())])
    outcomes, stopped = changes.carry_out(Client("Revoked"), [off], write=True)
    assert [outcome.result for outcome in outcomes] == ["changed"]
    assert stopped is None


def test_a_request_the_service_refuses_stops_the_rest():
    refusal = ApiError("Graph PIM: HTTP 400", status=400)
    client = Client(refusal)
    outcomes, stopped = changes.carry_out(client, three(), write=True)
    assert [outcome.result for outcome in outcomes] == [
        "failed",
        "as asked already",
        "not attempted",
    ]
    assert stopped is refusal


def test_a_role_that_waits_already_or_cannot_be_deactivated_is_not_sent():
    waiting = planned(eligible_entra=[entra_role()], requests_entra=[asked_for(entra_role())])
    outright = planned(OFF, active_entra=[entra_role(assignmentType="Assigned")])
    client = Client()
    outcomes, _stopped = changes.carry_out(client, [waiting, outright], write=True)
    assert [outcome.result for outcome in outcomes] == [
        "waiting for approval",
        "assigned outright, not activated",
    ]
    assert client.sent == []


def test_more_roles_than_the_limit_changes_none():
    client = Client()
    with pytest.raises(InputError, match="2 roles would change, and the most in one run is 1"):
        changes.carry_out(client, three(), write=True, limit=1)
    assert client.sent == []
    outcomes, _stopped = changes.carry_out(client, three(), write=True, limit=2)
    assert len(client.sent) == 2
    assert len(outcomes) == 3


def test_the_limit_is_twenty_unless_said():
    assert changes.MAX_CHANGES == 20
    plans = [planned(eligible_entra=[entra_role()])] * 21
    with pytest.raises(InputError, match="21 roles would change"):
        changes.carry_out(Client(), plans, write=True)


# What a refusal means ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "code", "says"),
    [
        ('The following policy rules failed: ["MfaRule"]', "RoleAssignmentRequestPolicy", "MFA"),
        ("failed", "RoleAssignmentRequestAcrsValidationFailed", "authentication context"),
        ("The active duration is too short", "ActiveDurationTooShort", "first five minutes"),
        ("The Role assignment already exists.", "RoleAssignmentExists", "active already"),
        ("pending", "PendingRoleAssignmentRequest", "waiting already"),
        ('rules failed: ["JustificationRule"]', None, "a reason it will accept"),
        ('rules failed: ["TicketingRule"]', None, "--ticket"),
        ('rules failed: ["ExpirationRule"]', None, "--for"),
        ('rules failed: ["mfarule"]', None, "MFA"),
    ],
    ids=[
        "mfa",
        "context",
        "too soon",
        "active",
        "waiting",
        "reason",
        "ticket",
        "duration",
        "whatever the case",
    ],
)
def test_a_refusal_that_says_why_is_given_what_to_do(message, code, says):
    refusal = ApiError(message, status=400, code=code, request_id="r-1")
    found = changes.explained(refusal)
    assert says in found.hint
    assert (str(found), found.status, found.code, found.request_id) == (message, 400, code, "r-1")


def test_a_refusal_that_does_not_say_why_is_left_as_it_was():
    refusal = ApiError("Graph PIM: HTTP 500", status=500, hint="try again")
    assert changes.explained(refusal) is refusal


def test_the_first_reason_a_refusal_gives_is_the_one_explained():
    refusal = ApiError('rules failed: ["MfaRule", "TicketingRule"]', status=400)
    assert "MFA" in changes.explained(refusal).hint


def test_the_time_is_only_ever_what_it_is_given():
    later = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
    found = planned(now=later, eligible_entra=[entra_role()])
    assert found.body["scheduleInfo"]["startDateTime"] == "2030-01-02T03:04:05Z"


def test_what_is_said_of_a_group_says_which_group():
    listed = {"eligible_groups": [group_access()]}
    with pytest.raises(InputError, match="member of Platform Admins wants a ticket"):
        planned(area="groups", rules_groups=rules(enabled=["Ticketing"]), **listed)
    long = replace(WHY, duration=timedelta(hours=9))
    with pytest.raises(InputError, match="member of Platform Admins can be active for 8h"):
        planned(long, "groups", **listed)
    with pytest.raises(InputError, match="settings of member of Platform Admins do not say"):
        planned(area="groups", rules_groups=rules(longest=""), **listed)
    found = planned(area="groups", rules_groups=rules(approval=True), **listed)
    assert found.notes == (
        "member of Platform Admins needs approval by Security Leads: the request waits for it",
    )
    _outcomes, stopped = changes.carry_out(Client("Denied"), [found], write=True)
    assert str(stopped) == "the request for member of Platform Admins came back Denied"
    one = standing("groups", **listed)
    with pytest.raises(NotFoundError, match="hold nor can activate member of Platform Admins"):
        changes.plan(replace(one, eligible=None), WHY, principal_id=ME, now=NOW)
