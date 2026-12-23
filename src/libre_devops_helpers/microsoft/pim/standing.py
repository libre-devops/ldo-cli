"""A role as it stands for whoever is signed in: whether they can activate it, hold it
now, or have asked for it and are waiting.

Each of the three areas names a role its own way: an Entra role by its definition and a
directory scope, an Azure role by its definition and a resource scope, a group by its id
and ``member`` or ``owner``. Each function here takes what the area's API listed for the
person (their eligible roles, their active ones and their requests) and picks one role
out of them. Nothing here asks an API anything.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import AmbiguousError, NotFoundError
from libre_devops_helpers.core.util import is_guid
from libre_devops_helpers.microsoft.pim.models import (
    Area,
    PimAssignment,
    PimRequest,
    PimSettings,
)
from libre_devops_helpers.microsoft.resource_ids import try_parse_resource_id

# How many scopes or groups a hint names before it stops.
_NAMED = 10
# How far apart Resource Manager may put the start of an activation and of the role it gave.
_SAME_MOMENT = timedelta(seconds=2)


@dataclass(frozen=True)
class Standing:
    """One role, as it stands for whoever is signed in.

    ``role`` and ``scope`` are as a person is shown them. ``role_id`` and ``place`` are as
    the API has them: a role definition's id and a directory or resource scope, or for a
    group ``member`` or ``owner`` and the group's id. ``eligible`` is set when the role can
    be activated, ``active`` when it is held now, ``waiting`` when an activation has been
    asked for and not yet approved. ``given_back`` is set for an Azure role deactivated so
    recently that Azure will not activate it again yet. ``settings`` is what activating it
    takes, read only when an activation is being planned.
    """

    area: Area
    role: str
    scope: str
    role_id: str
    place: str
    eligible: PimAssignment | None = None
    active: PimAssignment | None = None
    waiting: PimRequest | None = None
    given_back: bool = False
    settings: PimSettings | None = None

    @property
    def name(self) -> str:
        """What to call it in a sentence: the role, or for a group ``member of`` or
        ``owner of`` the group, since ``member`` alone does not say which."""
        return f"{self.role} of {self.scope}" if self.area == "groups" else self.role


def needs_settings(standing: Standing) -> bool:
    """Whether an activation would be planned for a role as it stands, and so what its
    settings ask is worth reading: it can be activated now, and neither is nor waits to be."""
    return (
        standing.eligible is not None
        and standing.active is None
        and standing.waiting is None
        and not standing.given_back
    )


def entra_standing(
    role_id: str,
    name: str,
    *,
    eligible: Sequence[PimAssignment],
    active: Sequence[PimAssignment],
    requests: Sequence[PimRequest] = (),
    directory_scope: str | None = None,
) -> Standing:
    """Where the Entra role ``role_id`` (shown as ``name``) stands, among the signed-in
    user's eligible roles, active roles and requests.

    A role can be theirs at more than one directory scope (the whole directory and an
    administrative unit, say): ``directory_scope`` says which. NotFoundError when the role
    is not theirs to activate or deactivate, AmbiguousError when it is theirs at several
    scopes and none was named.
    """
    mine = [item for item in [*eligible, *active] if _same(_entra_role(item), role_id)]
    place = _directory(mine, name, directory_scope)
    here = [item for item in mine if _same(_directory_scope(item), place)]
    return Standing(
        area="entra",
        role=name,
        scope=place,
        role_id=role_id,
        place=place,
        eligible=_first(here, "eligible"),
        active=_held(here),
        waiting=_waiting(
            requests,
            lambda request: (
                _same(fields.text(request.raw, "roleDefinitionId"), role_id)
                and _same(str(request.raw.get("directoryScopeId") or "/"), place)
            ),
        ),
    )


def group_standing(
    group: str,
    access: str,
    *,
    eligible: Sequence[PimAssignment],
    active: Sequence[PimAssignment],
    requests: Sequence[PimRequest] = (),
) -> Standing:
    """Where being a ``member`` or an ``owner`` (``access``) of ``group`` stands, among the
    signed-in user's eligible memberships, active ones and requests.

    ``group`` is the group's object id, or its name as those lists show it. NotFoundError
    when it is not theirs to activate or deactivate, AmbiguousError when several of their
    groups share the name.
    """
    mine = [
        item
        for item in [*eligible, *active]
        if item.role == access and _same(_group_id(item) if is_guid(group) else item.scope, group)
    ]
    ids = _distinct(_group_id(item) for item in mine)
    if not ids:
        raise NotFoundError(
            f"you are not {_article(access)} of a group {group!r} through PIM, nor can be",
            hint="list the groups you can activate with the eligible command, and give a "
            "group's object id if its name is not shown there; ownership is asked for with "
            "--owner",
        )
    if len(ids) > 1:
        raise AmbiguousError(
            f"{len(ids)} of your groups are named {group!r}",
            hint=f"give the group's object id: {_some(ids)}",
        )
    group_id = ids[0]
    return Standing(
        area="groups",
        role=access,
        scope=mine[0].scope,
        role_id=access,
        place=group_id,
        eligible=_first(mine, "eligible"),
        active=_held(mine),
        waiting=_waiting(
            requests,
            lambda request: (
                _same(fields.text(request.raw, "groupId"), group_id)
                and fields.text(request.raw, "accessId") == access
            ),
        ),
    )


def azure_standing(
    role: str,
    scope: str,
    *,
    eligible: Sequence[PimAssignment],
    active: Sequence[PimAssignment],
    requests: Sequence[PimRequest] = (),
) -> Standing:
    """Where the Azure role named ``role`` stands at ``scope`` (a resource scope's id),
    among the signed-in user's eligible roles, active roles and requests.

    The role is looked for at exactly that scope: one given at a management group is
    activated there, not at a subscription below it. NotFoundError when it is not theirs
    there, saying where it is. A role they have just given back is not held, whatever
    ``active`` says of it (see ``outright_at``).
    """
    named = [item for item in [*eligible, *active] if _same(item.role, role)]
    here = [item for item in named if _same(_arm(item, "scope"), scope)]
    if not here:
        elsewhere = _distinct(_arm(item, "scope") for item in named)
        raise NotFoundError(
            f"you neither hold nor can activate {role} at {scope}",
            hint=f"it is yours at: {_some(elsewhere)}"
            if elsewhere
            else "list the roles you can activate with the eligible command",
        )
    role_id = _arm(here[0], "roleDefinitionId")
    definition = _definition(here[0])
    same = [item for item in here if _same(_definition(item), definition)]
    # The person's own requests for this role here.
    own = [
        request
        for request in requests
        if _same(_definition(request), definition) and _same(_arm(request, "scope"), scope)
    ]
    left = [item for item in same if _given_back(item, own)]
    active_now = _held([item for item in same if item not in left])
    return Standing(
        area="azure",
        role=here[0].role,
        scope=here[0].scope,
        role_id=role_id,
        place=_arm(here[0], "scope"),
        eligible=_first(same, "eligible"),
        active=active_now,
        waiting=_waiting(own, lambda request: True),
        given_back=bool(left) and active_now is None,
    )


def outright_at(active: Iterable[PimAssignment], scope: str) -> bool:
    """Whether an Azure role is listed at ``scope`` as assigned outright.

    For some minutes after a role is deactivated Resource Manager lists it that way, with no
    end, though the role assignment behind it has gone, and refuses to activate it again
    (``RoleAssignmentExists``). The person's own requests tell the two apart, so they are
    worth reading when this is true.
    """
    return any(not item.activated and _same(_arm(item, "scope"), scope) for item in active)


def _given_back(item: PimAssignment, requests: Iterable[PimRequest]) -> bool:
    """Whether an Azure role listed as assigned outright was in fact activated, and has been
    deactivated since: it began with an activation of theirs, which a role that was assigned
    did not. ``requests`` are the person's own for that role at that scope."""
    if item.state != "active" or item.activated or item.starts is None:
        return False
    began = ended = False
    for request in requests:
        action = request.action.casefold()
        if action == "selfactivate" and request.starts is not None:
            began = began or abs(request.starts - item.starts) <= _SAME_MOMENT
        elif action == "selfdeactivate" and request.created is not None:
            done = request.status.casefold() in {"revoked", "provisioned"}
            ended = ended or (done and request.created > item.starts)
    return began and ended


def _directory(mine: Sequence[PimAssignment], name: str, asked: str | None) -> str:
    """The one directory scope a role is meant at: the one asked for, else the only one."""
    places = _distinct(_directory_scope(item) for item in mine)
    if asked is not None:
        for place in places:
            if _same(place, asked):
                return place
        raise NotFoundError(
            f"you neither hold nor can activate {name} at {asked.strip()}",
            hint=f"it is yours at: {_some(places)}"
            if places
            else "list the roles you can activate with the eligible command",
        )
    if not places:
        raise NotFoundError(
            f"you neither hold nor can activate the Entra role {name}",
            hint="list the roles you can activate with the eligible command",
        )
    if len(places) > 1:
        raise AmbiguousError(
            f"{name} is yours at {len(places)} directory scopes",
            hint=f"say which with --directory-scope: {_some(places)}",
        )
    return places[0]


def _first(items: Iterable[PimAssignment], state: str) -> PimAssignment | None:
    """The first of ``items`` in ``state`` (``eligible`` or ``active``)."""
    for item in items:
        if item.state == state:
            return item
    return None


def _held(items: Sequence[PimAssignment]) -> PimAssignment | None:
    """How a role is held now: by having been activated, when it is held that way at all,
    since that is the one that can be deactivated."""
    held = [item for item in items if item.state == "active"]
    for item in held:
        if item.activated:
            return item
    return held[0] if held else None


def _waiting(
    requests: Iterable[PimRequest], is_this: Callable[[PimRequest], bool]
) -> PimRequest | None:
    """The person's own request to activate this role that is still waiting for approval."""
    for request in requests:
        if request.action.casefold() == "selfactivate" and request.pending and is_this(request):
            return request
    return None


def _entra_role(item: PimAssignment) -> str:
    return fields.text(item.raw, "roleDefinitionId")


def _directory_scope(item: PimAssignment) -> str:
    return str(item.raw.get("directoryScopeId") or "/")


def _group_id(item: PimAssignment) -> str:
    return fields.text(item.raw, "groupId")


def _arm(item: PimAssignment | PimRequest, key: str) -> str:
    """One of a Resource Manager record's own properties."""
    return fields.text(fields.mapping(item.raw.get("properties")), key)


def _definition(item: PimAssignment | PimRequest) -> str:
    """The name of the role definition a Resource Manager record is for. The one role's id
    is written under whichever scope it was read at, so it is the name that says two
    records are for one role."""
    whole = _arm(item, "roleDefinitionId")
    parsed = try_parse_resource_id(whole)
    return parsed.name if parsed is not None else whole


def _same(first: str, second: str) -> bool:
    """Whether two ids or names are one, whatever the case of their letters."""
    return first.strip().casefold() == second.strip().casefold()


def _distinct(values: Iterable[str]) -> list[str]:
    """Each value once, in the order met, whatever the case of its letters."""
    found: dict[str, str] = {}
    for value in values:
        if value:
            found.setdefault(value.casefold(), value)
    return list(found.values())


def _some(values: Sequence[str]) -> str:
    """The first few of ``values``, for a hint."""
    return ", ".join(values[:_NAMED]) + (", ..." if len(values) > _NAMED else "")


def _article(access: str) -> str:
    return "an owner" if access == "owner" else "a member"
