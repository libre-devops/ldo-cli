"""PIM replies shared by the Azure resource, Entra role and group tests."""

import json
from datetime import UTC, datetime
from urllib.parse import parse_qs, unquote, urlsplit

from fakes.ids import SUBSCRIPTION

ME = "88888888-8888-8888-8888-888888888888"

RULES = [
    {
        "id": "Expiration_EndUser_Assignment",
        "isExpirationRequired": True,
        "maximumDuration": "PT8H",
    },
    {
        "id": "Enablement_EndUser_Assignment",
        "enabledRules": ["MultiFactorAuthentication", "Justification"],
    },
    {
        "id": "Approval_EndUser_Assignment",
        "setting": {
            "isApprovalRequired": True,
            "approvalStages": [{"primaryApprovers": [{"description": "Security Leads"}]}],
        },
    },
    {"id": "AuthenticationContext_EndUser_Assignment", "isEnabled": True, "claimValue": "c1"},
    {
        "id": "Expiration_Admin_Eligibility",
        "isExpirationRequired": False,
        "maximumDuration": "P365D",
    },
    {"id": "Expiration_Admin_Assignment", "isExpirationRequired": True, "maximumDuration": "P180D"},
]


def query(request) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}


# What follows is a tenant's PIM as whoever is signed in sees it, for the commands that
# activate and deactivate a role: it answers what they read, and records what it is sent.

NOW = datetime(2026, 9, 24, 10, 0, tzinfo=UTC)
READER = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"
SECURITY_ADMIN = "194ae4cb-b126-40b2-bd5b-6091b380977d"
GROUP = "55555555-5555-5555-5555-555555555555"
OTHER_GROUP = "66666666-6666-6666-6666-666666666666"
UNIT = "/administrativeUnits/99999999-9999-9999-9999-999999999999"
SCOPE = f"/subscriptions/{SUBSCRIPTION}"
_DEFINITIONS = f"{SCOPE}/providers/Microsoft.Authorization/roleDefinitions"
OWNER = f"{_DEFINITIONS}/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
ELIGIBILITY = "b1477448-2cc6-4ceb-93b4-54a202a89413"
ROLE_NAMES = {READER: "Global Reader", SECURITY_ADMIN: "Security Administrator"}
GROUP_NAMES = {GROUP: "Platform Admins", OTHER_GROUP: "Platform Admins"}

# A role that takes nothing but a reason, for eight hours at most.
PLAIN_RULES = [
    {"id": "Expiration_EndUser_Assignment", "maximumDuration": "PT8H"},
    {"id": "Enablement_EndUser_Assignment", "enabledRules": ["Justification"]},
    {"id": "Approval_EndUser_Assignment", "setting": {"isApprovalRequired": False}},
]


def rules(*, longest: str = "PT8H", enabled=("Justification",), approval: bool = False) -> list:
    """A role's settings: the longest it is active, what it wants, whether it is approved."""
    return [
        {"id": "Expiration_EndUser_Assignment", "maximumDuration": longest},
        {"id": "Enablement_EndUser_Assignment", "enabledRules": list(enabled)},
        {
            "id": "Approval_EndUser_Assignment",
            "setting": {
                "isApprovalRequired": approval,
                "approvalStages": [{"primaryApprovers": [{"description": "Security Leads"}]}],
            },
        },
    ]


def entra_role(role: str = READER, *, scope: str = "/", **more) -> dict:
    """An Entra role as Graph lists it among someone's eligible or active roles."""
    return {
        "principalId": ME,
        "roleDefinitionId": role,
        "directoryScopeId": scope,
        "memberType": "Direct",
        **more,
    }


def group_access(group: str = GROUP, access: str = "member", **more) -> dict:
    """Membership or ownership of a group, as Graph lists it."""
    return {
        "principalId": ME,
        "groupId": group,
        "accessId": access,
        "memberType": "Direct",
        **more,
    }


def azure_role(
    role: str = "Owner", *, scope: str = SCOPE, definition: str = OWNER, **properties
) -> dict:
    """An Azure role as Resource Manager lists it."""
    return {
        "id": f"{scope}/providers/Microsoft.Authorization/x/{role}",
        "properties": {
            "principalId": ME,
            "roleDefinitionId": definition,
            "scope": scope,
            "memberType": "Direct",
            "roleEligibilityScheduleId": (
                f"{scope}/providers/Microsoft.Authorization/roleEligibilitySchedules/{ELIGIBILITY}"
            ),
            "expandedProperties": {
                "roleDefinition": {"displayName": role, "id": definition},
                "scope": {"displayName": "sub-platform-dev", "id": scope},
            },
            **properties,
        },
    }


def activated(item: dict, *, since: str = "2026-09-24T09:00:00Z") -> dict:
    """``item`` as it is listed once activated: active, through PIM, from ``since``."""
    extra = {"assignmentType": "Activated", "startDateTime": since}
    if "properties" in item:
        return {**item, "properties": {**item["properties"], **extra}}
    return {**item, **extra}


def asked_for(item: dict, *, status: str = "PendingApproval", action: str = "selfActivate") -> dict:
    """The request to activate ``item``, as it is listed while it waits."""
    if "properties" in item:
        kind = "SelfActivate" if action == "selfActivate" else action
        extra = {"status": status, "requestType": kind}
        return {**item, "properties": {**item["properties"], **extra}}
    return {**item, "id": "request-1", "status": status, "action": action}


def given_back(
    item: dict, *, since: str = "2026-09-24T09:00:00Z", at: str = "2026-09-24T09:58:00Z"
) -> tuple[dict, list[dict]]:
    """An Azure role that was activated at ``since`` and deactivated at ``at``, as Resource
    Manager lists it for some minutes after: assigned, with no end. With it, the person's own
    requests, which say what happened."""
    left = {"assignmentType": "Assigned", "startDateTime": since}
    asked = {"requestType": "SelfActivate", "status": "Provisioned", "createdOn": since}
    ended = {"requestType": "SelfDeactivate", "status": "Revoked", "createdOn": at}
    properties = item["properties"]
    return {**item, "properties": {**properties, **left}}, [
        {
            "id": "request-1",
            "properties": {**properties, **asked, "scheduleInfo": {"startDateTime": since}},
        },
        {"id": "request-2", "properties": {**properties, **ended}},
    ]


class PimTenant:
    """A tenant's PIM, as whoever is signed in sees it.

    ``eligible``, ``active`` and ``requests`` hold, by area, what each API lists for them,
    and ``rules`` each area's role settings (a group's owners have those under ``owners``,
    when they are given any of their own). ``sent`` is every request that would change
    something, as (method, path, body); ``answers`` is what the next of them come back
    with, in order (a status, or a whole reply). Once they run out it is ``Provisioned``,
    or ``Revoked`` for a deactivation, as the service gives them.
    """

    def __init__(self) -> None:
        self.eligible: dict[str, list] = {"entra": [], "groups": [], "azure": []}
        self.active: dict[str, list] = {"entra": [], "groups": [], "azure": []}
        self.requests: dict[str, list] = {"entra": [], "groups": [], "azure": []}
        self.rules: dict[str, list] = {area: PLAIN_RULES for area in ("entra", "groups", "azure")}
        self.fail: dict[str, tuple] = {}
        self.answers: list = []
        self.sent: list[tuple[str, str, dict]] = []
        self.read: list[str] = []

    def __call__(self, request):
        parts = urlsplit(request.url)
        path = unquote(parts.path)
        for fragment, reply in self.fail.items():
            if fragment in path:
                return reply
        if request.method != "GET":
            return self.change(request, parts.netloc, path)
        self.read.append(path)
        if parts.netloc == "management.azure.com":
            return self.arm(path, query(request).get("$filter", ""))
        return self.graph(path, query(request).get("$filter", ""))

    def change(self, request, host: str, path: str):
        """Record a request that changes something, and answer it as told."""
        azure = host == "management.azure.com"
        collections = (
            ["/roleAssignmentScheduleRequests/"]
            if azure
            else [
                "/v1.0/roleManagement/directory/roleAssignmentScheduleRequests",
                "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests",
            ]
        )
        wanted = "PUT" if azure else "POST"
        fits = any(part in path for part in collections) if azure else path in collections
        if request.method != wanted or not fits:
            raise AssertionError(f"unexpected {request.method} {path}")
        self.sent.append((request.method, path, json.loads(request.body)))
        done = "Revoked" if b"selfdeactivate" in request.body.lower() else "Provisioned"
        answer = self.answers.pop(0) if self.answers else done
        if isinstance(answer, tuple | Exception):
            return answer
        return (201, {"properties": {"status": answer}} if azure else {"status": answer})

    def graph(self, path: str, asked: str = ""):
        roles = "/v1.0/roleManagement/directory/"
        groups = "/v1.0/identityGovernance/privilegedAccess/group/"
        if path == f"{roles}roleDefinitions":
            names = [{"id": key, "displayName": name} for key, name in ROLE_NAMES.items()]
            return (200, {"value": names})
        if path.startswith("/v1.0/groups/"):
            return (200, {"displayName": GROUP_NAMES[path.rsplit("/", 1)[-1]]})
        if path == "/v1.0/policies/roleManagementPolicyAssignments":
            area = "groups" if "scopeType eq 'Group'" in asked else "entra"
            if "roleDefinitionId eq 'owner'" in asked:
                area = "owners" if "owners" in self.rules else area
            return (200, {"value": [{"policy": {"rules": self.rules[area]}}]})
        mine = "/filterByCurrentUser(on='principal')"
        listed = {
            f"{roles}roleEligibilityScheduleInstances{mine}": self.eligible["entra"],
            f"{roles}roleAssignmentScheduleInstances{mine}": self.active["entra"],
            f"{roles}roleAssignmentScheduleRequests{mine}": self.requests["entra"],
            f"{groups}eligibilityScheduleInstances{mine}": self.eligible["groups"],
            f"{groups}assignmentScheduleInstances{mine}": self.active["groups"],
            f"{groups}assignmentScheduleRequests{mine}": self.requests["groups"],
        }
        if path in listed:
            return (200, {"value": listed[path]})
        raise AssertionError(f"unexpected Graph path {path}")

    def arm(self, path: str, asked: str = ""):
        root = "/providers/Microsoft.Authorization/"
        if path.startswith(root) and asked not in ("asTarget()", "asApprover()"):
            # As Resource Manager answers asRequestor() at the root, whoever asks.
            message = "The requestor does not have permissions. Please use $filter=asTarget()"
            return (400, {"error": {"code": "InsufficientPermissions", "message": message}})
        listed = {
            f"{root}roleEligibilityScheduleInstances": self.eligible["azure"],
            f"{root}roleAssignmentScheduleInstances": self.active["azure"],
            f"{root}roleAssignmentScheduleRequests": self.requests["azure"],
        }
        if path in listed:
            return (200, {"value": listed[path]})
        if path.endswith(f"{root}roleDefinitions"):
            return (200, {"value": [{"id": OWNER}]})
        if path.endswith(f"{root}roleManagementPolicyAssignments"):
            return (200, {"value": [{"properties": {"effectiveRules": self.rules["azure"]}}]})
        raise AssertionError(f"unexpected ARM path {path}")
