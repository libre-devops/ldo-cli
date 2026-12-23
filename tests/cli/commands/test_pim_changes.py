"""The pim commands that activate and deactivate a role, end to end over a fake tenant."""

import json

import pytest
from typer.testing import CliRunner

from fakes.azcli import account_json, az_runner
from fakes.http import fake_session
from fakes.ids import OTHER_SUBSCRIPTION, SUBSCRIPTION, TENANT
from fakes.pim import (
    ELIGIBILITY,
    GROUP,
    ME,
    NOW,
    OTHER_GROUP,
    OWNER,
    READER,
    RULES,
    SCOPE,
    SECURITY_ADMIN,
    UNIT,
    PimTenant,
    activated,
    asked_for,
    azure_role,
    entra_role,
    group_access,
    rules,
)
from fakes.tenant import usage_error
from fakes.tokens import graph_claims, make_jwt
from libre_devops_helpers.cli import app
from libre_devops_helpers.cli.runtime import Runtime
from libre_devops_helpers.core.errors import (
    AmbiguousError,
    ApiError,
    ConfigError,
    InputError,
    NotFoundError,
)

CONFIG = f"""
[microsoft]
default_profile = "tenant"

[microsoft.profiles.tenant]
tenant_id = "{TENANT}"
"""
ROLES = "/v1.0/roleManagement/directory/roleAssignmentScheduleRequests"
GROUPS = "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests"
WHY = ["--reason", "On call"]
STARTS = "2026-09-24T10:00:00Z"

runner = CliRunner()


def signs_in_as(claims, azure_claims=None):
    """An Azure CLI that hands out tokens for whoever ``claims`` say, and for Resource
    Manager for whoever ``azure_claims`` say when they are given."""

    def respond(args):
        if args[:2] == ["account", "get-access-token"]:
            resource = args[args.index("--resource") + 1]
            mine = azure_claims if azure_claims and "management" in resource else claims
            token = make_jwt(graph_claims(aud=resource.rstrip("/"), **mine))
            return (0, json.dumps({"accessToken": token, "expires_on": 4_102_444_800}), "")
        if args[:2] == ["account", "show"]:
            return (0, json.dumps(account_json(SUBSCRIPTION, TENANT, default=True)), "")
        raise AssertionError(args)

    return respond


@pytest.fixture
def tenant():
    """Eligible for an Entra role, a group and an Azure role, with none of them active."""
    found = PimTenant()
    found.eligible["entra"] = [entra_role(), entra_role(SECURITY_ADMIN)]
    found.eligible["groups"] = [group_access()]
    found.eligible["azure"] = [azure_role()]
    return found


def pim(tmp_path, tenant, *args, stdin=None, claims=None, azure_claims=None):
    config = tmp_path / "config.toml"
    config.write_text(CONFIG, encoding="utf-8")
    graph = {"oid": ME} if claims is None else claims
    obj = Runtime(
        config_path=config,
        az_runner=az_runner(signs_in_as(graph, azure_claims))[0],
        session=fake_session(tenant)[0],
        now=lambda: NOW,
    )
    return runner.invoke(app, ["pim", *args], obj=obj, input=stdin)


def table(result) -> list[list[str]]:
    """The rows of a command's CSV: what it would change, or did."""
    return [line.split(",") for line in result.stdout.splitlines()[1:]]


# Activating -------------------------------------------------------------------------------


def test_without_write_activate_only_says_what_it_would_ask_for(tmp_path, tenant):
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "-o", "csv")
    assert result.exit_code == 3, result.output
    assert result.stdout.splitlines()[0] == "ROLE,SCOPE,CHANGE,FROM,TO,RESULT"
    assert table(result) == [
        ["Global Reader", "/", "state", "eligible", "active", "to change"],
        ["Global Reader", "/", "duration", "-", "8h", "to change"],
    ]
    assert tenant.sent == []
    assert "1 role(s) to change, 0 as asked already (--write makes the changes)" in result.stderr


def test_write_sends_the_request_and_says_the_role_changed(tmp_path, tenant):
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write", "-o", "csv")
    assert result.exit_code == 0, result.output
    assert [row[-1] for row in table(result)] == ["changed", "changed"]
    assert tenant.sent == [
        (
            "POST",
            ROLES,
            {
                "action": "selfActivate",
                "principalId": ME,
                "roleDefinitionId": READER,
                "directoryScopeId": "/",
                "justification": "On call",
                "scheduleInfo": {
                    "startDateTime": STARTS,
                    "expiration": {"type": "AfterDuration", "duration": "PT8H"},
                },
            },
        )
    ]
    assert "changed 1 role(s); 0 as asked already" in result.stderr


def test_a_role_active_by_the_next_run_is_left_alone(tmp_path, tenant):
    args = ["activate", "Global Reader", *WHY, "--write", "-o", "csv"]
    assert pim(tmp_path, tenant, *args).exit_code == 0
    tenant.active["entra"] = [activated(entra_role())]
    again = pim(tmp_path, tenant, *args)
    assert again.exit_code == 0, again.output
    assert table(again) == [["Global Reader", "/", "-", "-", "-", "as asked already"]]
    assert len(tenant.sent) == 1
    assert "changed 0 role(s); 1 as asked already" in again.stderr


def test_json_gives_the_duration_as_the_api_has_it(tmp_path, tenant):
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--for", "90m", "-o", "json")
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout) == [
        {
            "role": "Global Reader",
            "scope": "/",
            "result": "to change",
            "changes": [
                {"field": "state", "from": "eligible", "to": "active"},
                {"field": "duration", "from": None, "to": "PT1H30M"},
            ],
        }
    ]


def test_several_roles_go_in_one_run_and_one_named_twice_goes_once(tmp_path, tenant):
    result = pim(
        tmp_path,
        tenant,
        "activate",
        "Global Reader",
        " Security Administrator ",
        READER,
        *WHY,
        "--write",
        "-o",
        "csv",
    )
    assert result.exit_code == 0, result.output
    assert [row[0] for row in table(result)[::2]] == ["Global Reader", "Security Administrator"]
    assert [body["roleDefinitionId"] for _method, _path, body in tenant.sent] == [
        READER,
        SECURITY_ADMIN,
    ]


def test_a_role_is_named_whole_commas_and_all(tmp_path, tenant):
    # Not as a list of names is elsewhere: a role's name has spaces in it, and may have a
    # comma, so each argument is one role.
    result = pim(tmp_path, tenant, "activate", "Global Reader,Security Administrator", *WHY)
    assert isinstance(result.exception, NotFoundError)
    assert "no Entra role is named 'Global Reader,Security Administrator'" in str(result.exception)
    assert "--from-file" not in pim(tmp_path, tenant, "activate", "--help").output


def test_for_ticket_and_ticket_system_go_with_the_request(tmp_path, tenant):
    result = pim(
        tmp_path,
        tenant,
        "activate",
        "Global Reader",
        "-r",
        " Change 12 ",
        "--for",
        "2h",
        "--ticket",
        "CHG12",
        "--ticket-system",
        "ServiceNow",
        "--write",
    )
    assert result.exit_code == 0, result.output
    body = tenant.sent[0][2]
    assert body["justification"] == "Change 12"
    assert body["scheduleInfo"]["expiration"] == {"type": "AfterDuration", "duration": "PT2H"}
    assert body["ticketInfo"] == {"ticketNumber": "CHG12", "ticketSystem": "ServiceNow"}


def test_an_azure_role_is_put_under_its_scope(tmp_path, tenant):
    result = pim(
        tmp_path, tenant, "activate", "owner", "--scope", SCOPE, *WHY, "--write", "-o", "csv"
    )
    assert result.exit_code == 0, result.output
    assert table(result) == [
        ["Owner", "sub-platform-dev", "state", "eligible", "active", "changed"],
        ["Owner", "sub-platform-dev", "duration", "-", "8h", "changed"],
    ]
    ((method, path, body),) = tenant.sent
    assert method == "PUT"
    assert path.startswith(
        f"{SCOPE}/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/"
    )
    assert body["properties"] == {
        "principalId": ME,
        "roleDefinitionId": OWNER,
        "requestType": "SelfActivate",
        "linkedRoleEligibilityScheduleId": ELIGIBILITY,
        "justification": "On call",
        "scheduleInfo": {
            "startDateTime": STARTS,
            "expiration": {"type": "AfterDuration", "duration": "PT8H"},
        },
    }


def test_a_group_is_activated_by_name_or_id_as_member_or_owner(tmp_path, tenant):
    tenant.eligible["groups"].append(group_access(access="owner"))
    member = pim(
        tmp_path, tenant, "activate", "--group", "Platform Admins", *WHY, "--write", "-o", "csv"
    )
    assert member.exit_code == 0, member.output
    assert table(member)[0] == [
        "member",
        "Platform Admins",
        "state",
        "eligible",
        "active",
        "changed",
    ]
    owner = pim(tmp_path, tenant, "activate", "--group", GROUP, "--owner", *WHY, "--write")
    assert owner.exit_code == 0, owner.output
    assert [(path, body["accessId"], body["groupId"]) for _method, path, body in tenant.sent] == [
        (GROUPS, "member", GROUP),
        (GROUPS, "owner", GROUP),
    ]
    assert tenant.sent[0][2]["scheduleInfo"]["expiration"]["type"] == "afterDuration"


def test_several_groups_go_in_one_run(tmp_path, tenant):
    tenant.eligible["groups"].append(group_access(OTHER_GROUP))
    result = pim(
        tmp_path, tenant, "activate", "--group", GROUP, "--group", OTHER_GROUP, *WHY, "--write"
    )
    assert result.exit_code == 0, result.output
    assert [body["groupId"] for _method, _path, body in tenant.sent] == [GROUP, OTHER_GROUP]


def test_a_directory_scope_says_which_of_a_roles_scopes(tmp_path, tenant):
    tenant.eligible["entra"].append(entra_role(scope=UNIT))
    unsure = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write")
    assert isinstance(unsure.exception, AmbiguousError)
    assert unsure.exception.hint == f"say which with --directory-scope: /, {UNIT}"
    result = pim(
        tmp_path, tenant, "activate", "Global Reader", "--directory-scope", UNIT, *WHY, "--write"
    )
    assert result.exit_code == 0, result.output
    assert [body["directoryScopeId"] for _method, _path, body in tenant.sent] == [UNIT]


def test_a_role_that_needs_approval_is_asked_for_and_then_waits(tmp_path, tenant):
    tenant.rules["entra"] = rules(approval=True)
    tenant.answers = ["PendingApproval"]
    args = ["activate", "Global Reader", *WHY, "--write", "-o", "csv"]
    result = pim(tmp_path, tenant, *args)
    assert result.exit_code == 3, result.output
    assert [row[-1] for row in table(result)] == ["waiting for approval"] * 2
    assert "Global Reader needs approval by Security Leads: the request waits for it" in (
        result.stderr
    )
    assert "changed 0 role(s); 0 as asked already" in result.stderr
    assert "1 role(s) waiting for approval" in result.stderr
    assert len(tenant.sent) == 1
    # The request is listed now, so a second run sends nothing and says it waits.
    tenant.requests["entra"] = [asked_for(entra_role())]
    again = pim(tmp_path, tenant, *args)
    assert again.exit_code == 3, again.output
    assert table(again) == [["Global Reader", "/", "-", "-", "-", "waiting for approval"]]
    assert "role Global Reader was waiting for approval: left alone" in again.stderr
    assert "role(s) waiting for approval" not in again.stderr
    assert len(tenant.sent) == 1


def test_what_microsoft_will_check_is_said_before_the_request_goes(tmp_path, tenant):
    tenant.rules["entra"] = RULES
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY)
    assert result.exit_code == 3, result.output
    assert "Global Reader needs MFA" in result.stderr
    assert "authentication context c1" in result.stderr
    assert tenant.sent == []


@pytest.mark.parametrize(
    ("more", "kind", "message"),
    [
        (["--for", "9h"], InputError, "can be active for 8h at most"),
        (["--for", "8"], InputError, "'8' has no unit"),
        (["--for", "90s"], InputError, "whole minutes"),
        (["--reason", " "], InputError, "an activation says why"),
        (["--ticket-system", "ServiceNow"], InputError, "only with the ticket's number"),
    ],
    ids=["too long", "no unit", "seconds", "a blank reason", "a system alone"],
)
def test_what_cannot_be_asked_stops_the_run_with_nothing_sent(
    tmp_path, tenant, more, kind, message
):
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, *more, "--write")
    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, kind)
    assert message in str(result.exception)
    assert tenant.sent == []


def test_a_role_that_wants_a_ticket_stops_every_role_in_the_run(tmp_path, tenant):
    tenant.rules["entra"] = rules(enabled=["Ticketing"])
    result = pim(
        tmp_path, tenant, "activate", "Global Reader", "Security Administrator", *WHY, "--write"
    )
    assert isinstance(result.exception, InputError)
    assert str(result.exception) == "Global Reader wants a ticket"
    assert tenant.sent == []


def test_a_role_that_is_not_mine_stops_the_run_before_anything_is_sent(tmp_path, tenant):
    tenant.eligible["entra"] = [entra_role()]
    result = pim(
        tmp_path, tenant, "activate", "Global Reader", "Security Administrator", *WHY, "--write"
    )
    assert isinstance(result.exception, NotFoundError)
    assert "the Entra role Security Administrator" in str(result.exception)
    assert tenant.sent == []
    elsewhere = pim(
        tmp_path,
        tenant,
        "activate",
        "Owner",
        "--scope",
        f"/subscriptions/{OTHER_SUBSCRIPTION}",
        *WHY,
        "--write",
    )
    assert isinstance(elsewhere.exception, NotFoundError)
    assert elsewhere.exception.hint == f"it is yours at: {SCOPE}"
    assert tenant.sent == []


def test_more_roles_than_max_changes_sends_none(tmp_path, tenant):
    args = ["activate", "Global Reader", "Security Administrator", *WHY, "--max-changes", "1"]
    dry = pim(tmp_path, tenant, *args)
    assert dry.exit_code == 3, dry.output
    assert "more than one run changes (1)" in dry.stderr
    written = pim(tmp_path, tenant, *args, "--write")
    assert isinstance(written.exception, InputError)
    assert "2 roles would change, and the most in one run is 1" in str(written.exception)
    assert tenant.sent == []


def test_a_request_refused_shows_how_far_the_run_got_and_why(tmp_path, tenant):
    refusal = {
        "error": {
            "code": "RoleAssignmentRequestPolicyValidationFailed",
            "message": 'The following policy rules failed: ["MfaRule"]',
        }
    }
    tenant.answers = ["Provisioned", (400, refusal)]
    result = pim(
        tmp_path,
        tenant,
        "activate",
        "Global Reader",
        "Security Administrator",
        READER,
        *WHY,
        "--write",
        "-o",
        "csv",
    )
    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, ApiError)
    assert [(row[0], row[-1]) for row in table(result)[::2]] == [
        ("Global Reader", "changed"),
        ("Security Administrator", "failed"),
    ]
    assert "sign in again with MFA" in result.exception.hint
    assert len(tenant.sent) == 2


def test_a_request_that_comes_back_denied_is_a_failure(tmp_path, tenant):
    tenant.answers = ["Denied"]
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write", "-o", "csv")
    assert result.exit_code == 1, result.output
    assert [row[-1] for row in table(result)] == ["failed", "failed"]
    assert str(result.exception) == "the request for Global Reader came back Denied"


# Who is signed in -------------------------------------------------------------------------


def test_the_request_names_whoever_the_token_is_for_and_nobody_else(tmp_path, tenant):
    other = "12121212-1212-1212-1212-121212121212"
    result = pim(
        tmp_path, tenant, "activate", "Global Reader", *WHY, "--write", claims={"oid": other}
    )
    assert result.exit_code == 0, result.output
    assert tenant.sent[0][2]["principalId"] == other
    assert "--user" not in pim(tmp_path, tenant, "activate", "--help").output
    assert "--user" not in pim(tmp_path, tenant, "deactivate", "--help").output


@pytest.mark.parametrize(
    ("claims", "message"),
    [
        ({"oid": ME, "idtyp": "app"}, "signs in as an app"),
        ({}, "does not say who it is for"),
    ],
    ids=["an app", "nobody"],
)
def test_a_sign_in_that_is_nobodys_to_activate_with_reads_nothing(
    tmp_path, tenant, claims, message
):
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write", claims=claims)
    assert isinstance(result.exception, ConfigError)
    assert message in str(result.exception)
    assert tenant.read == []
    assert tenant.sent == []


def test_a_token_without_the_scopes_says_which_sign_in_has_them(tmp_path, tenant):
    tenant.fail["roleEligibilityScheduleInstances"] = (
        403,
        {
            "error": {
                "code": "UnknownError",
                "message": '{"errorCode":"PermissionScopeNotGranted","message":"missing scope"}',
            }
        },
    )
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY)
    assert isinstance(result.exception, ApiError)
    assert 'auth = "interactive"' in result.exception.hint
    azure = pim(tmp_path, tenant, "activate", "Owner", "--scope", SCOPE, *WHY)
    assert isinstance(azure.exception, ApiError)
    assert 'auth = "interactive"' not in (azure.exception.hint or "")


def test_a_refused_role_says_why_and_not_what_a_403_most_often_means(tmp_path, tenant):
    said = 'The following policy rules failed: ["MfaRule"]'
    code = "RoleAssignmentRequestPolicyValidationFailed"
    tenant.answers = [(403, {"error": {"code": code, "message": said}})]
    result = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write")
    assert isinstance(result.exception, ApiError)
    assert "sign in again with MFA" in result.exception.hint


# How the roles are named ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "name a role, or a group with --group"),
        (["--owner", "Global Reader"], "--owner goes with --group"),
        (["Global Reader", " "], "a role or a group is named by something"),
        (["--group", ""], "a role or a group is named by something"),
        (["Global Reader", "--group", "Platform Admins"], "give roles, or groups with --group"),
        (["--group", "Platform Admins", "--scope", SCOPE], "give roles, or groups with --group"),
        (
            ["--group", "Platform Admins", "--directory-scope", "/"],
            "give roles, or groups with --group",
        ),
        (
            ["Owner", "--scope", SCOPE, "--directory-scope", "/"],
            "an Azure role (--scope) or an Entra role (--directory-scope), not both",
        ),
    ],
    ids=[
        "nothing",
        "owner of a role",
        "a blank role",
        "a blank group",
        "both",
        "a group's scope",
        "a group's unit",
        "two scopes",
    ],
)
@pytest.mark.parametrize("command", ["activate", "deactivate"])
def test_roles_named_in_a_way_that_does_not_say_which_are_refused(
    tmp_path, tenant, command, args, message
):
    why = WHY if command == "activate" else []
    result = pim(tmp_path, tenant, command, *args, *why, "--write")
    assert result.exit_code == 2, result.output
    assert message in usage_error(result)
    assert tenant.read == []
    assert tenant.sent == []


def test_activate_needs_a_reason(tmp_path, tenant):
    result = pim(tmp_path, tenant, "activate", "Global Reader", "--write")
    assert result.exit_code == 2, result.output
    assert "--reason" in usage_error(result)
    assert tenant.sent == []


# Deactivating -----------------------------------------------------------------------------


def test_deactivate_only_says_what_it_would_do_until_given_write(tmp_path, tenant):
    tenant.active["entra"] = [activated(entra_role())]
    dry = pim(tmp_path, tenant, "deactivate", "Global Reader", "-o", "csv")
    assert dry.exit_code == 3, dry.output
    assert table(dry) == [["Global Reader", "/", "state", "active", "eligible", "to change"]]
    assert tenant.sent == []
    written = pim(tmp_path, tenant, "deactivate", "Global Reader", "--write", "-o", "csv")
    assert written.exit_code == 0, written.output
    assert table(written) == [["Global Reader", "/", "state", "active", "eligible", "changed"]]
    assert tenant.sent == [
        (
            "POST",
            ROLES,
            {
                "action": "selfDeactivate",
                "principalId": ME,
                "roleDefinitionId": READER,
                "directoryScopeId": "/",
            },
        )
    ]
    tenant.active["entra"] = []
    again = pim(tmp_path, tenant, "deactivate", "Global Reader", "--write", "-o", "csv")
    assert again.exit_code == 0, again.output
    assert table(again) == [["Global Reader", "/", "-", "-", "-", "as asked already"]]
    assert len(tenant.sent) == 1


@pytest.mark.parametrize(
    ("area", "item", "named"),
    [
        ("entra", entra_role(), ["Global Reader"]),
        ("groups", group_access(), ["--group", "Platform Admins"]),
        ("azure", azure_role(), ["Owner", "--scope", SCOPE]),
    ],
    ids=["entra", "groups", "azure"],
)
def test_deactivate_reads_neither_requests_nor_settings(tmp_path, tenant, area, item, named):
    tenant.active[area] = [activated(item)]
    result = pim(tmp_path, tenant, "deactivate", *named)
    assert result.exit_code == 3, result.output
    assert tenant.read
    assert not any("Requests" in path or "olicy" in path.lower() for path in tenant.read)


def test_an_azure_role_and_a_group_are_deactivated_where_they_are(tmp_path, tenant):
    tenant.active["azure"] = [activated(azure_role())]
    tenant.active["groups"] = [activated(group_access())]
    azure = pim(tmp_path, tenant, "deactivate", "Owner", "--scope", SCOPE, "--write")
    assert azure.exit_code == 0, azure.output
    group = pim(tmp_path, tenant, "deactivate", "--group", "Platform Admins", "--write")
    assert group.exit_code == 0, group.output
    (put, path, first), (post, collection, second) = tenant.sent
    assert (put, post, collection) == ("PUT", "POST", GROUPS)
    assert path.startswith(f"{SCOPE}/providers/Microsoft.Authorization/")
    assert first == {
        "properties": {
            "principalId": ME,
            "roleDefinitionId": OWNER,
            "requestType": "SelfDeactivate",
            "linkedRoleEligibilityScheduleId": ELIGIBILITY,
        }
    }
    assert second == {
        "accessId": "member",
        "principalId": ME,
        "groupId": GROUP,
        "action": "selfDeactivate",
    }


def test_a_role_assigned_outright_is_left_alone_with_a_warning(tmp_path, tenant):
    tenant.active["entra"] = [entra_role(assignmentType="Assigned")]
    result = pim(tmp_path, tenant, "deactivate", "Global Reader", "--write", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert table(result) == [
        ["Global Reader", "/", "-", "-", "-", '"assigned outright', ' not activated"']
    ]
    assert "role Global Reader was assigned outright, not activated: left alone" in result.stderr
    assert tenant.sent == []


def test_a_role_in_its_first_five_minutes_is_left_alone_with_a_warning(tmp_path, tenant):
    tenant.active["entra"] = [activated(entra_role(), since="2026-09-24T09:56:00Z")]
    result = pim(tmp_path, tenant, "deactivate", "Global Reader", "--write", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert table(result)[0][-1] == "activated less than five minutes ago"
    assert "was activated less than five minutes ago: left alone" in result.stderr
    assert tenant.sent == []


def test_deactivate_takes_no_reason_duration_or_ticket(tmp_path, tenant):
    for option in ("--reason", "--for", "--ticket", "--ticket-system"):
        result = pim(tmp_path, tenant, "deactivate", "Global Reader", option, "x")
        assert result.exit_code == 2, (option, result.output)
        assert "No such option" in usage_error(result)


@pytest.mark.parametrize("command", ["activate", "deactivate"])
def test_the_help_says_nothing_is_sent_without_write(tmp_path, tenant, command):
    text = usage_error(pim(tmp_path, tenant, command, "--help"))
    assert "Without --write this only says" in text
    assert "--max-changes" in text


def test_a_group_that_is_left_alone_is_named_in_the_warning(tmp_path, tenant):
    tenant.requests["groups"] = [asked_for(group_access())]
    result = pim(tmp_path, tenant, "activate", "--group", GROUP, *WHY, "--write", "-o", "csv")
    assert result.exit_code == 3, result.output
    assert table(result) == [["member", "Platform Admins", "-", "-", "-", "waiting for approval"]]
    assert "role member of Platform Admins was waiting for approval: left alone" in result.stderr
    assert tenant.sent == []


def test_who_is_signed_in_is_read_from_the_token_the_areas_api_is_sent(tmp_path, tenant):
    other = "abcdef12-3456-7890-abcd-ef1234567890"
    claims = {"claims": {"oid": ME}, "azure_claims": {"oid": other}}
    azure = pim(tmp_path, tenant, "activate", "Owner", "--scope", SCOPE, *WHY, "--write", **claims)
    assert azure.exit_code == 0, azure.output
    graph = pim(tmp_path, tenant, "activate", "Global Reader", *WHY, "--write", **claims)
    assert graph.exit_code == 0, graph.output
    (_put, _path, first), (_post, _collection, second) = tenant.sent
    assert first["properties"]["principalId"] == other
    assert second["principalId"] == ME
