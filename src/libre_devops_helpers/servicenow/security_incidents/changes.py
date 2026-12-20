"""Raising a security incident: what it would be made with, and making it.

``read`` checks every value given against the fields the instance defines for a security
incident, turning labels and names into what ServiceNow stores, before anything is sent.
An open security incident with the same short description already is the one asked for,
so raising it again makes no second one. ``carry_out`` then makes it, or only says what it
would make, by the rules everything that changes a site shares (``core.changes``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType

from libre_devops_helpers.core import brand
from libre_devops_helpers.core import changes as shared
from libre_devops_helpers.core.changes import Change
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.util import closest
from libre_devops_helpers.servicenow.security_incidents.client import SecurityIncidentClient
from libre_devops_helpers.servicenow.security_incidents.models import Field, SecurityIncident
from libre_devops_helpers.servicenow.security_incidents.values import resolve

SHORT_DESCRIPTION = "short_description"
# A field whose choices depend on another's value, and that other field.
_DEPENDS_ON = {"subcategory": "category"}
_NAME = re.compile("[a-z][a-z0-9_]*")


@dataclass(frozen=True)
class Asked:
    """A security incident to raise: its short description, and the other fields to give it
    as a person wrote them (``("severity", "High")``), in the order given."""

    short_description: str
    values: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Plan:
    """What raising would do: the security incident's fields, as ``changes`` a person is
    shown and as the ``body`` ServiceNow is sent. ``existing`` is the open one that has the
    short description already, when there is one: then nothing is raised."""

    short_description: str
    changes: tuple[Change, ...] = ()
    body: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    existing: SecurityIncident | None = None
    problem: str = ""


Outcome = shared.Outcome[Plan]


def read(client: SecurityIncidentClient, asked: Asked) -> Plan:
    """The plan for ``asked``: every value checked and turned into what is stored, and any
    open security incident with the same short description found."""
    defined = {one.name: one for one in client.fields()}
    short = _short_description(asked.short_description, defined.get(SHORT_DESCRIPTION))
    given = _given(asked.values, defined)
    stored: dict[str, str] = {SHORT_DESCRIPTION: short}
    found: list[Change] = [Change(SHORT_DESCRIPTION, None, short)]
    for name, text in given:
        depends_on = stored.get(_DEPENDS_ON.get(name, ""), "")
        value, shown = resolve(defined[name], text, client, depends_on=depends_on)
        stored[name] = value
        found.append(Change(name, None, shown))
    _check_assignee(client, stored, found)
    existing = client.open_with(short)
    if existing is not None:
        return Plan(short, existing=existing)
    return Plan(short, changes=tuple(found), body=MappingProxyType(stored))


def carry_out(
    client: SecurityIncidentClient, plan: Plan, *, write: bool
) -> tuple[Outcome, ApiError | None, SecurityIncident | None]:
    """What became of ``plan``, the error that stopped it if one did, and the security
    incident made, when one was."""
    made: list[SecurityIncident] = []

    def change(one: Plan) -> None:
        made.append(client.create(one.body))

    outcomes, stopped = shared.carry_out(
        [plan], change, write=write, what="security incidents", limit=1
    )
    return outcomes[0], stopped, (made[0] if made else None)


def _check_assignee(
    client: SecurityIncidentClient, stored: Mapping[str, str], shown: Sequence[Change]
) -> None:
    """Refuse a person who is not in the assignment group given with them: the instance
    would refuse the security incident for it, after the rest was checked."""
    user, group = stored.get("assigned_to"), stored.get("assignment_group")
    if not user or not group or client.is_member(user, group):
        return
    names = {change.field: str(change.after) for change in shown}
    raise InputError(
        f"{names['assigned_to']} is not a member of {names['assignment_group']}",
        hint="assign someone in the group, or leave assigned_to out for the group to pick it up",
    )


def _short_description(text: str, defined: Field | None) -> str:
    """The short description, trimmed, and no longer than the field takes."""
    short = " ".join(text.split())
    if not short:
        raise InputError("a security incident needs a short description")
    longest = defined.max_length if defined is not None else None
    if longest is not None and len(short) > longest:
        raise InputError(
            f"the short description has {len(short)} characters; it takes {longest} at most",
            hint="put the rest in --description",
        )
    return short


def _given(
    values: Sequence[tuple[str, str]], defined: Mapping[str, Field]
) -> list[tuple[str, str]]:
    """The fields given, each once and each one a security incident has, in an order that
    sets a field before one whose choices depend on it."""
    seen: set[str] = set()
    for name, _ in values:
        _check_name(name, defined)
        if name in seen:
            raise InputError(f"{name} is given twice")
        seen.add(name)
    order = {name: place for place, (name, _) in enumerate(values)}
    for later, earlier in _DEPENDS_ON.items():
        if later in order and earlier not in order:
            # A subcategory's value means one thing in one category and another in the
            # next (35 is spear phishing, or unauthorised monitoring), so it needs its own.
            raise InputError(f"{later} depends on {earlier}: set {earlier} too")
        if later in order:
            order[later] = max(order[later], order[earlier]) + len(values)
    return sorted(values, key=lambda pair: order[pair[0]])


def _check_name(name: str, defined: Mapping[str, Field]) -> None:
    """Refuse a name that is not one of a security incident's fields."""
    if name == SHORT_DESCRIPTION:
        raise InputError("give the short description as the first argument, not as a field")
    if not _NAME.fullmatch(name) or name not in defined:
        near = closest(name, defined)
        raise InputError(
            f"a security incident has no field {name!r}",
            hint=(f"did you mean {near!r}? " if near else "")
            + f"{brand.command('snow sir fields')} lists them, with what each takes",
        )
