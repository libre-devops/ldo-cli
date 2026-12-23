"""Activating and deactivating a role of one's own through PIM.

``plan`` compares what is asked with a role as it stands for whoever is signed in
(``standing``) and gives the change a person is shown and the request that makes it. A
role active already is left alone, and so is one whose activation is waiting for
approval, so asking twice sends nothing the second time. What the role's settings ask of
an activation that can be checked here is checked before anything is sent: how long it
may last, and whether it wants a ticket. ``carry_out`` then sends each plan's request
through a client, or only says what it would do, by the rules everything that changes a
tenant shares (``core.changes``).

Only the signed-in user's own roles: the request names them as its principal, and nothing
here assigns a role to anyone or approves a request.

What Microsoft documents, and what it does not: the request that activates a role has an
example in each API's reference. The one that deactivates is named there without one, so
its body here follows the properties the reference lists. MFA and a Conditional Access
authentication context are the service's to enforce: a request it refuses for want of
either is explained, not answered.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from libre_devops_helpers.core import changes as shared
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.changes import (
    AS_ASKED,
    CHANGED,
    FAILED,
    MAX_CHANGES,
    NOT_ATTEMPTED,
    TO_CHANGE,
    Change,
)
from libre_devops_helpers.core.errors import ApiError, ConfigError, InputError, NotFoundError
from libre_devops_helpers.core.util import format_span, is_guid, parse_duration, require_guid
from libre_devops_helpers.microsoft.pim.models import PimSettings
from libre_devops_helpers.microsoft.pim.standing import Standing
from libre_devops_helpers.microsoft.resource_ids import try_parse_resource_id
from libre_devops_helpers.microsoft.tokens import DecodedToken

__all__ = [
    "AS_ASKED",
    "CHANGED",
    "FAILED",
    "JUST_ENDED",
    "MAX_CHANGES",
    "NOT_ATTEMPTED",
    "STANDING",
    "TOO_SOON",
    "TO_CHANGE",
    "WAITING",
    "Asked",
    "Change",
    "Changer",
    "Outcome",
    "Plan",
    "carry_out",
    "check",
    "duration",
    "explained",
    "plan",
    "principal",
]

# What became of a role, beside the words every change shares: its activation was asked
# for and an approver has yet to answer.
WAITING = "waiting for approval"
# Why a role that is held cannot be deactivated.
STANDING = "assigned outright, not activated"
TOO_SOON = "activated less than five minutes ago"
# Why a role that is not held cannot be activated yet.
JUST_ENDED = "deactivated too recently to be activated again"

# Microsoft refuses to deactivate a role in its first five minutes.
_SETTLE = timedelta(minutes=5)
_ISO = re.compile(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", re.IGNORECASE)
# The control characters a line of text cannot hold.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# What a request can come back as that says it will not happen. A deactivation that worked
# comes back revoked, since it is the role that was.
_REFUSED = frozenset(
    {
        "denied",
        "admindenied",
        "failed",
        "failedasresourceislocked",
        "canceled",
        "revoked",
        "timedout",
        "invalid",
    }
)
# What it comes back as while an approver has yet to answer.
_WAITING = frozenset({"pendingapproval", "pendingadmindecision"})

# What the service says when it refuses a request, and what to do about each. Microsoft's
# reference lists none of these: they are what its answers have been seen to hold, and are
# only ever used to add a hint to the error it gave.
_REFUSALS = (
    (
        "MfaRule",
        "the role wants MFA, and this sign-in has not done it: sign in again with MFA, then "
        "run this again",
    ),
    (
        "AcrsValidationFailed",
        "the role wants a Conditional Access authentication context, which cannot be given "
        "from here: activate it in the portal",
    ),
    (
        "ActiveDurationTooShort",
        "a role cannot be deactivated in its first five minutes: try again shortly",
    ),
    (
        "RoleAssignmentExists",
        "the role is active already, or was deactivated moments ago: try again in a few minutes",
    ),
    ("PendingRoleAssignmentRequest", "a request for this role is waiting already"),
    ("JustificationRule", "the role wants a reason it will accept"),
    ("TicketingRule", "the role wants a ticket: give its number with --ticket"),
    ("ExpirationRule", "the role will not be active for that long: give less with --for"),
)


@dataclass(frozen=True)
class Asked:
    """What to do with a role: activate it (``activate``), or deactivate it.

    An activation says why (``reason``), and may say for how long (``duration``: left None,
    it is the longest the role allows) and under which ticket (``ticket``, in
    ``ticket_system``). A deactivation says none of them.
    """

    activate: bool = True
    reason: str = ""
    duration: timedelta | None = None
    ticket: str = ""
    ticket_system: str = ""


@dataclass(frozen=True)
class Plan:
    """What would change about one role: the changes a person is shown (its ``state``, and
    for an activation its ``duration``, as ISO 8601) and the ``body`` the API is sent to
    make them. ``problem`` says why a role that is not as asked is left alone all the same:
    its activation is waiting for approval, it was deactivated too recently, or it is held
    in a way that cannot be deactivated. ``notes`` are what a person should know before the
    request goes: that the role needs approval, MFA or an authentication context.
    """

    standing: Standing
    changes: tuple[Change, ...] = ()
    body: Mapping[str, Any] = field(default_factory=dict)
    problem: str = ""
    notes: tuple[str, ...] = ()


# A plan, and what became of it: to change, changed, as asked already, waiting for
# approval, failed, not attempted, or the plan's problem.
Outcome = shared.Outcome[Plan]


class Changer(Protocol):
    """What ``carry_out`` needs of a client: a way to send one plan's request."""

    def change(self, planned: Plan) -> str:
        """Send the request ``planned`` holds, and give the status it came back with."""


def principal(token: DecodedToken) -> str:
    """The object id of whoever ``token`` is for: the one person whose roles a request made
    with it can activate. ConfigError for an app's token, which has no roles to activate,
    or one that does not say who it is for."""
    if token.identity_type == "app":
        raise ConfigError(
            "this profile signs in as an app, which has no roles of its own to activate",
            hint="use a profile that signs in as you",
        )
    if not is_guid(token.object_id):
        raise ConfigError(
            "the sign-in's token does not say who it is for",
            hint="use a profile that signs in as you",
        )
    return token.object_id.strip().lower()


def duration(text: str) -> timedelta:
    """How long to activate a role for, as a person gives it: ``8h``, ``30m``, ``1h30m``,
    or ISO 8601 as the role's settings show it (``PT8H``). InputError for anything else,
    and for a number with no unit."""
    value = text.strip()
    if value.isdigit():
        raise InputError(f"{text!r} has no unit", hint="use e.g. 8h, 30m or 1h30m")
    return _iso(value) or parse_duration(value)


def check(asked: Asked) -> Asked:
    """``asked`` with its text trimmed, once it is something a request can carry.
    InputError for an activation with no reason, for text that is not one line, for a
    duration that is not whole minutes, and for a deactivation given what only an
    activation takes."""
    if not asked.activate:
        if asked != Asked(activate=False):
            raise InputError("only an activation takes a reason, a duration or a ticket")
        return asked
    cleaned = replace(
        asked,
        reason=_line(asked.reason, "a reason"),
        ticket=_line(asked.ticket, "a ticket's number"),
        ticket_system=_line(asked.ticket_system, "a ticket system's name"),
    )
    if not cleaned.reason:
        raise InputError("an activation says why", hint="give the reason with --reason")
    if cleaned.ticket_system and not cleaned.ticket:
        raise InputError("a ticket system is named only with the ticket's number")
    if cleaned.duration is not None:
        seconds = cleaned.duration.total_seconds()
        if seconds < 60 or seconds % 60:
            raise InputError(
                "a role is activated for whole minutes", hint="use e.g. 8h, 30m or 1h30m"
            )
    return cleaned


def plan(standing: Standing, asked: Asked, *, principal_id: str, now: datetime) -> Plan:
    """What ``asked`` (checked first) would change about a role as it stands.

    ``principal_id`` is the signed-in user's object id, whom the request names. ``now`` is
    when the activation starts, and what a deactivation's five minutes are counted to.
    InputError when the activation cannot be as asked: longer than the role allows, or
    without the ticket it wants. NotFoundError for a role the person neither holds nor can
    activate.
    """
    wanted = check(asked)
    me = require_guid(principal_id, "an object id")
    if standing.eligible is None and standing.active is None:
        raise NotFoundError(f"you neither hold nor can activate {standing.name}")
    if wanted.activate:
        return _activation(standing, wanted, me, now)
    return _deactivation(standing, me, now)


def carry_out(
    client: Changer, plans: Iterable[Plan], *, write: bool, limit: int = MAX_CHANGES
) -> tuple[tuple[Outcome, ...], ApiError | None]:
    """What became of each of ``plans``, in order, and the error that stopped the requests
    if one did. Nothing is sent unless ``write``, and nothing at all when more roles would
    change than ``limit``. A request that comes back waiting for approval gives its role
    ``WAITING`` rather than changed; one that comes back refused is a failure, and the
    rest are not attempted."""
    # By each plan's identity: a plan holds a mapping, so it cannot be a key itself.
    answers: dict[int, str] = {}

    def send(planned: Plan) -> None:
        status = client.change(planned)
        if _is_refused(planned, status):
            raise ApiError(f"the request for {planned.standing.name} came back {status}")
        answers[id(planned)] = status

    outcomes, stopped = shared.carry_out(plans, send, write=write, what="roles", limit=limit)
    return tuple(_settled(outcome, answers) for outcome in outcomes), stopped


def refusal_hint(exc: ApiError) -> str | None:
    """What to do about a request the service refused, when its answer says why."""
    text = f"{exc.code or ''} {exc}".casefold()
    return next((hint for marker, hint in _REFUSALS if marker.casefold() in text), None)


def explained(exc: ApiError) -> ApiError:
    """A request the service refused, with what to do about it when its answer says why."""
    hint = refusal_hint(exc)
    if hint is None:
        return exc
    return ApiError(
        str(exc), status=exc.status, code=exc.code, request_id=exc.request_id, hint=hint
    )


def _is_refused(planned: Plan, status: str) -> bool:
    said = status.casefold()
    deactivates = any(change.after == "eligible" for change in planned.changes)
    return said in _REFUSED and not (deactivates and said == "revoked")


def _settled(outcome: Outcome, answers: Mapping[int, str]) -> Outcome:
    """An outcome, with a request that was sent and now waits for approval said to wait."""
    status = answers.get(id(outcome.plan), "")
    if outcome.result == CHANGED and status.casefold() in _WAITING:
        return Outcome(outcome.plan, WAITING)
    return outcome


def _activation(standing: Standing, wanted: Asked, me: str, now: datetime) -> Plan:
    """The request that activates a role, unless it is active or one is waiting."""
    if standing.active is not None:
        return Plan(standing)
    if standing.waiting is not None:
        return Plan(standing, problem=WAITING)
    if standing.given_back:
        return Plan(standing, problem=JUST_ENDED)
    settings = standing.settings
    if settings is None:
        raise ValueError("an activation is planned with the role's settings read")
    span = _span(standing, wanted, settings)
    if settings.requires_ticket and not wanted.ticket:
        raise InputError(f"{standing.name} wants a ticket", hint="give its number with --ticket")
    return Plan(
        standing,
        (Change("state", "eligible", "active"), Change("duration", None, _iso_text(span))),
        _ACTIVATIONS[standing.area](standing, wanted, me, now, span),
        notes=_notes(standing.name, settings),
    )


def _deactivation(standing: Standing, me: str, now: datetime) -> Plan:
    """The request that deactivates a role, when it is held by having been activated."""
    active = standing.active
    if active is None:
        return Plan(standing)
    if not active.activated:
        return Plan(standing, problem=STANDING)
    if active.starts is not None and now - active.starts < _SETTLE:
        return Plan(standing, problem=TOO_SOON)
    return Plan(
        standing,
        (Change("state", "active", "eligible"),),
        _DEACTIVATIONS[standing.area](standing, me),
    )


def _span(standing: Standing, wanted: Asked, settings: PimSettings) -> timedelta:
    """How long the activation lasts: what was asked, within the longest the role allows,
    else that longest."""
    longest = _iso(settings.max_activation)
    if wanted.duration is None:
        if longest is None:
            raise InputError(
                f"the settings of {standing.name} do not say how long it may be active",
                hint="say how long with --for",
            )
        return longest
    if longest is not None and wanted.duration > longest:
        raise InputError(
            f"{standing.name} can be active for {format_span(longest)} at most",
            hint="give that or less with --for, or leave --for out for the longest",
        )
    return wanted.duration


def _notes(role: str, settings: PimSettings) -> tuple[str, ...]:
    """What activating the role takes that cannot be checked from here."""
    notes = []
    if settings.requires_approval:
        by = f" by {', '.join(settings.approvers)}" if settings.approvers else ""
        notes.append(f"{role} needs approval{by}: the request waits for it")
    if settings.requires_mfa:
        notes.append(f"{role} needs MFA: if the request is refused, sign in again with MFA")
    if settings.authentication_context:
        notes.append(
            f"{role} asks for the authentication context {settings.authentication_context}, "
            "which cannot be given from here: if the request is refused, activate it in the "
            "portal"
        )
    return tuple(notes)


def _entra_activation(
    standing: Standing, wanted: Asked, me: str, now: datetime, span: timedelta
) -> dict[str, Any]:
    return {
        "action": "selfActivate",
        "principalId": me,
        "roleDefinitionId": standing.role_id,
        "directoryScopeId": standing.place,
        "justification": wanted.reason,
        # The reference's own example writes AfterDuration for an Entra role, and
        # afterDuration for a group.
        "scheduleInfo": _schedule(now, span, "AfterDuration"),
        **_ticket(wanted),
    }


def _group_activation(
    standing: Standing, wanted: Asked, me: str, now: datetime, span: timedelta
) -> dict[str, Any]:
    return {
        "accessId": standing.role_id,
        "principalId": me,
        "groupId": standing.place,
        "action": "selfActivate",
        "justification": wanted.reason,
        "scheduleInfo": _schedule(now, span, "afterDuration"),
        **_ticket(wanted),
    }


def _azure_activation(
    standing: Standing, wanted: Asked, me: str, now: datetime, span: timedelta
) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "principalId": me,
        "roleDefinitionId": standing.role_id,
        "requestType": "SelfActivate",
        "linkedRoleEligibilityScheduleId": _eligibility(standing),
        "justification": wanted.reason,
        "scheduleInfo": _schedule(now, span, "AfterDuration"),
        **_ticket(wanted),
    }
    # An eligibility given with a condition is activated with it, as the reference's
    # example is.
    eligible = fields.mapping(standing.eligible.raw.get("properties")) if standing.eligible else {}
    if fields.text(eligible, "condition"):
        properties["condition"] = fields.text(eligible, "condition")
        properties["conditionVersion"] = fields.text(eligible, "conditionVersion")
    return {"properties": properties}


def _entra_deactivation(standing: Standing, me: str) -> dict[str, Any]:
    return {
        "action": "selfDeactivate",
        "principalId": me,
        "roleDefinitionId": standing.role_id,
        "directoryScopeId": standing.place,
    }


def _group_deactivation(standing: Standing, me: str) -> dict[str, Any]:
    return {
        "accessId": standing.role_id,
        "principalId": me,
        "groupId": standing.place,
        "action": "selfDeactivate",
    }


def _azure_deactivation(standing: Standing, me: str) -> dict[str, Any]:
    return {
        "properties": {
            "principalId": me,
            "roleDefinitionId": standing.role_id,
            "requestType": "SelfDeactivate",
            "linkedRoleEligibilityScheduleId": _eligibility(standing),
        }
    }


_ACTIVATIONS = {
    "entra": _entra_activation,
    "groups": _group_activation,
    "azure": _azure_activation,
}
_DEACTIVATIONS = {
    "entra": _entra_deactivation,
    "groups": _group_deactivation,
    "azure": _azure_deactivation,
}


def _eligibility(standing: Standing) -> str:
    """The name of the eligibility an Azure role comes from, which its request links
    itself to: from the eligible role, else from the active one that came of it."""
    found = ""
    if standing.eligible is not None:
        properties = fields.mapping(standing.eligible.raw.get("properties"))
        found = fields.text(properties, "roleEligibilityScheduleId")
    if not found and standing.active is not None:
        properties = fields.mapping(standing.active.raw.get("properties"))
        found = fields.text(properties, "linkedRoleEligibilityScheduleId")
    parsed = None if is_guid(found) else try_parse_resource_id(found)
    name = parsed.name if parsed is not None else found
    if not is_guid(name):
        raise ApiError(f"Azure PIM did not say which eligibility {standing.role} comes from")
    return name.strip().lower()


def _schedule(now: datetime, span: timedelta, kind: str) -> dict[str, Any]:
    """From ``now``, for ``span``: every example in the reference gives the start."""
    return {
        "startDateTime": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiration": {"type": kind, "duration": _iso_text(span)},
    }


def _ticket(wanted: Asked) -> dict[str, Any]:
    """The ticket an activation is under, when it has one."""
    if not wanted.ticket:
        return {}
    info = {"ticketNumber": wanted.ticket}
    if wanted.ticket_system:
        info["ticketSystem"] = wanted.ticket_system
    return {"ticketInfo": info}


def _iso(text: str) -> timedelta | None:
    """An ISO 8601 duration of days, hours, minutes and seconds (``PT8H``, ``P1D``), or
    None when ``text`` is not one."""
    match = _ISO.fullmatch(text.strip())
    if match is None or not any(match.groups()):
        return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)


def _iso_text(span: timedelta) -> str:
    """Whole minutes as ISO 8601, in hours and minutes as the reference writes them:
    ``PT8H``, ``PT30M``, ``PT1H30M``."""
    hours, minutes = divmod(int(span.total_seconds()) // 60, 60)
    return "PT" + (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "")


def _line(value: str, what: str) -> str:
    """``value`` trimmed, when it is one line of text."""
    text = value.strip()
    if _CONTROL.search(text):
        raise InputError(f"{what} is one line of text")
    return text
