"""Commands that change which of your PIM roles are active: activate and deactivate.

Each reads how the roles named stand for whoever is signed in, says what it would ask
for, and sends nothing without ``--write``. A role that is as asked already is left alone,
so a command run twice sends nothing the second time. Only your own roles: nothing here
assigns a role to anyone, or approves a request. ``register`` adds them to the reading
commands of ``pim.py``.
"""

from dataclasses import dataclass
from typing import Annotated

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.changes import MaxChangesOption, WriteOption, report
from libre_devops_helpers.cli.commands.pim import area_hint, spoken_duration
from libre_devops_helpers.cli.options import (
    OutputOption,
    ProfileOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.cli.runtime import MicrosoftRuntime
from libre_devops_helpers.core.errors import LdoError
from libre_devops_helpers.microsoft.config import Profile
from libre_devops_helpers.microsoft.pim import Area, Standing, changes
from libre_devops_helpers.microsoft.pim.changes import Asked, Changer, Plan
from libre_devops_helpers.microsoft.tokens import decode_token

RolesArgument = Annotated[
    list[str] | None,
    typer.Argument(
        metavar="ROLE",
        help='The roles, by name, each its own argument: "Global Reader" Owner. A name '
        "with a space in it is quoted.",
        show_default=False,
    ),
]
ScopeOption = Annotated[
    str | None,
    typer.Option(
        "--scope",
        help="For Azure roles: where the roles are yours, e.g. /subscriptions/SUBSCRIPTION_ID.",
        show_default=False,
    ),
]
DirectoryScopeOption = Annotated[
    str | None,
    typer.Option(
        "--directory-scope",
        help="For an Entra role that is yours at more than one directory scope: which, "
        "e.g. / or /administrativeUnits/ID.",
        show_default=False,
    ),
]
GroupOption = Annotated[
    list[str] | None,
    typer.Option(
        "--group",
        help="A PIM for Groups group, by name or object id, in place of roles. Repeatable.",
        show_default=False,
    ),
]
OwnerOption = Annotated[
    bool, typer.Option("--owner", help="With --group: ownership, rather than membership.")
]


@dataclass(frozen=True)
class _Named:
    """Which roles a command was given, and where: role names, with a scope for Azure
    roles, or groups."""

    roles: list[str] | None
    scope: str | None
    directory_scope: str | None
    groups: list[str] | None
    owner: bool


def activate(
    ctx: typer.Context,
    reason: Annotated[
        str,
        typer.Option(
            "--reason", "-r", help="Why: the justification PIM records.", show_default=False
        ),
    ],
    roles: RolesArgument = None,
    scope: ScopeOption = None,
    directory_scope: DirectoryScopeOption = None,
    group: GroupOption = None,
    owner: OwnerOption = False,
    for_: Annotated[
        str | None,
        typer.Option(
            "--for",
            help="How long, e.g. 8h, 30m or 1h30m. Default: the longest the role allows.",
            show_default=False,
        ),
    ] = None,
    ticket: Annotated[
        str | None,
        typer.Option(
            "--ticket", help="The ticket's number, for a role that wants one.", show_default=False
        ),
    ] = None,
    ticket_system: Annotated[
        str | None,
        typer.Option(
            "--ticket-system", help="With --ticket: the system it is in.", show_default=False
        ),
    ] = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Activate roles of your own through PIM: Entra roles by name, Azure roles with
    --scope, or groups with --group.

    Only your own, and only those you are eligible for, as the eligible command lists
    them. How each stands and what its settings ask is read before anything is sent. A
    role active already is left alone, and so is one whose request is waiting for approval,
    or an Azure role deactivated in the last few minutes, which Azure refuses to activate.
    A duration longer than the role allows, or no ticket for a role that wants one, stops
    the run with nothing sent. Without --for a role is active for the longest its settings
    allow.

    A role that needs approval is asked for and then waits: the run says so and exits 3,
    and a later run finds it active. Microsoft checks MFA and any Conditional Access
    authentication context itself: a request it refuses for want of one is explained, not
    answered.

    Without --write this only says what it would ask for, and exits 3 when there is
    something to activate. Entra roles and groups need a profile that signs in as you with
    the PIM scopes, which the Azure CLI's token never has; Azure roles work with the Azure
    CLI's sign-in.
    """
    asked = Asked(
        reason=reason,
        duration=changes.duration(for_) if for_ is not None else None,
        ticket=ticket or "",
        ticket_system=ticket_system or "",
    )
    named = _Named(roles, scope, directory_scope, group, owner)
    _change(ctx, asked, named, limit=max_changes, write=write, profile=profile, output=output)


def deactivate(
    ctx: typer.Context,
    roles: RolesArgument = None,
    scope: ScopeOption = None,
    directory_scope: DirectoryScopeOption = None,
    group: GroupOption = None,
    owner: OwnerOption = False,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Deactivate roles you activated through PIM, before their time is up: Entra roles
    by name, Azure roles with --scope, or groups with --group.

    Only what was activated. A role assigned outright is left alone, with a warning, and
    so is one activated less than five minutes ago, which Microsoft refuses to deactivate.
    A role that is not active is as asked already.

    Without --write this only says what it would do, and exits 3 when there is something
    to deactivate.
    """
    named = _Named(roles, scope, directory_scope, group, owner)
    _change(
        ctx,
        Asked(activate=False),
        named,
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def register(group: typer.Typer) -> None:
    """Add the commands that activate and deactivate roles to ``group`` (the ``pim``
    commands)."""
    for name, command in (("activate", activate), ("deactivate", deactivate)):
        group.command(name)(command)


def _change(
    ctx: typer.Context,
    asked: Asked,
    named: _Named,
    *,
    limit: int,
    write: bool,
    profile: str | None,
    output: Output,
) -> None:
    """Read how each role stands, say what ``asked`` would do about it, and with ``write``
    send the requests. Every role is read, and every request planned, before any is sent,
    so a role that is not the person's, or cannot be activated as asked, stops the run
    with nothing sent."""
    area = _area(named)
    runtime = get_runtime(ctx)
    microsoft = runtime.microsoft
    selected = microsoft.profile(profile)
    try:
        me = _signed_in(microsoft, selected, area)
        client, standings = _standings(microsoft, selected, area, named, asked.activate)
        plans = [
            changes.plan(standing, asked, principal_id=me, now=runtime.now())
            for standing in standings
        ]
    except LdoError as exc:
        # The same error, of the same kind, with what to do about it in this area.
        exc.hint = area_hint(area, str(exc)) or exc.hint
        raise
    for planned in plans:
        for note in planned.notes:
            render.note(note)
    outcomes, stopped = changes.carry_out(client, plans, write=write, limit=limit)
    if stopped is not None:
        # Why the role itself was refused says more than what a 403 most often means.
        refused = changes.refusal_hint(stopped)
        stopped.hint = refused or area_hint(area, str(stopped)) or stopped.hint
    report(
        output,
        outcomes,
        what="role",
        columns=("role", "scope"),
        named=_shown,
        limit=limit,
        write=write,
        stopped=stopped,
        waiting=changes.WAITING,
        shown={"duration": spoken_duration},
        called=_called,
    )


def _area(named: _Named) -> Area:
    """Which of the three PIM areas the roles named are in, once they are named in a way
    that says: groups with --group, Azure roles with --scope, else Entra roles."""
    if any(not name.strip() for name in [*(named.roles or []), *(named.groups or [])]):
        raise typer.BadParameter("a role or a group is named by something")
    if named.groups:
        if named.roles or named.scope is not None or named.directory_scope is not None:
            raise typer.BadParameter(
                "give roles, or groups with --group, not both: --scope and "
                "--directory-scope are for roles"
            )
        return "groups"
    if named.owner:
        raise typer.BadParameter("--owner goes with --group")
    if not named.roles:
        raise typer.BadParameter("name a role, or a group with --group")
    if named.scope is not None and named.directory_scope is not None:
        raise typer.BadParameter(
            "a role is an Azure role (--scope) or an Entra role (--directory-scope), not both"
        )
    return "azure" if named.scope is not None else "entra"


def _signed_in(microsoft: MicrosoftRuntime, profile: Profile, area: Area) -> str:
    """The object id of whoever the profile signs in as, from the token the area's API is
    sent: the one person whose roles these commands change."""
    resource = profile.cloud.arm_url if area == "azure" else profile.cloud.graph_url
    token = microsoft.tokens(profile).get_token(resource, profile.tenant_id).token
    return changes.principal(decode_token(token))


def _standings(
    microsoft: MicrosoftRuntime, profile: Profile, area: Area, named: _Named, activating: bool
) -> tuple[Changer, list[Standing]]:
    """The area's client, and how each role named stands for whoever is signed in."""
    if area == "groups":
        graph = microsoft.graph_pim(profile)
        return graph, graph.group_standings(
            named.groups or [],
            access="owner" if named.owner else "member",
            activating=activating,
        )
    roles = named.roles or []
    if area == "azure":
        azure = microsoft.azure_pim(profile)
        return azure, azure.standings(roles, named.scope or "", activating=activating)
    graph = microsoft.graph_pim(profile)
    return graph, graph.role_standings(
        roles, directory_scope=named.directory_scope, activating=activating
    )


def _shown(planned: Plan) -> tuple[str, str]:
    """The two things that say which role a plan is for."""
    return planned.standing.role, planned.standing.scope


def _called(planned: Plan) -> str:
    """What a plan's role is called in a sentence."""
    return planned.standing.name
