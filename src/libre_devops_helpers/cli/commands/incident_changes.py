"""Commands that change incidents: assign, status, classify, close, comment and tag.

Each reads the incidents named, says what it would change about each, and changes nothing
without ``--write``. What is already as asked is left alone, so a command run twice changes
nothing the second time. ``register`` adds them to the reading commands of ``incidents.py``.
"""

from dataclasses import replace
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import (
    ColumnOption,
    FromFileOption,
    OutputOption,
    ProfileOption,
    SheetOption,
    SortOption,
    UniqueOption,
    WhereOption,
    get_runtime,
    names,
)
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.microsoft.incidents import Incident, changes
from libre_devops_helpers.microsoft.incidents.changes import Asked, Outcome

_COLOURS = {
    changes.TO_CHANGE: "yellow",
    changes.CHANGED: "green",
    changes.AS_ASKED: "green",
    changes.FAILED: "red",
    changes.NOT_ATTEMPTED: "yellow",
}

IdsArgument = Annotated[
    list[str] | None,
    typer.Argument(
        metavar="ID",
        help='The incidents\' numbers: "1,2,3", several arguments, or - to read stdin.',
        show_default=False,
    ),
]
WriteOption = Annotated[
    bool, typer.Option("--write", help="Make the changes, rather than only say which.")
]
MaxChangesOption = Annotated[
    int,
    typer.Option(
        "--max-changes",
        min=1,
        help="The most incidents one run changes. With more to change, --write changes none.",
    ),
]
AsOption = Annotated[
    str,
    typer.Option(
        "--as",
        help=f"What the incidents were: {', '.join(changes.CLASSIFICATIONS)}.",
        show_default=False,
    ),
]
DeterminationOption = Annotated[
    str | None,
    typer.Option(
        "--determination",
        help="What sort of thing they were: one of the classification's own, named above.",
        show_default=False,
    ),
]


def assign(
    ctx: typer.Context,
    incidents: IdsArgument = None,
    to: Annotated[
        str | None,
        typer.Option("--to", help="The owner, by user principal name.", show_default=False),
    ] = None,
    me: Annotated[bool, typer.Option("--me", help="Assign them to you.")] = False,
    nobody: Annotated[bool, typer.Option("--nobody", help="Take their owner away.")] = False,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Give incidents an owner: someone by name (--to), you (--me), or nobody (--nobody).

    Without --write this only says what it would change, and exits 3 when there is
    something to change. An incident that has that owner already is left alone. Needs
    SecurityIncident.ReadWrite.All and a role such as Security Operator: use a profile
    with your own app registration.
    """
    if sum([to is not None, me, nobody]) != 1:
        raise typer.BadParameter("give one of --to, --me or --nobody")
    if to is not None and not to.strip():
        raise typer.BadParameter("name the owner, or use --nobody", param_hint="--to")
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        # --me is filled in once there is a client to ask who that is.
        Asked(assigned_to=to or ""),
        me=me,
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def status(
    ctx: typer.Context,
    to: Annotated[str, typer.Option("--to", help="active or in-progress.", show_default=False)],
    incidents: IdsArgument = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Say where incidents stand: active, or in progress. Reopens one that was resolved.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. To resolve incidents use close, which records what they were.
    Needs what assign does.
    """
    wanted = changes.status_named(to)
    if wanted == changes.RESOLVED:
        raise typer.BadParameter(
            "use close to resolve incidents: it records what they were", param_hint="--to"
        )
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        Asked(status=wanted),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def classify(
    ctx: typer.Context,
    classification: AsOption,
    incidents: IdsArgument = None,
    determination: DeterminationOption = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Say what incidents were: a classification, and its determination.

    The two go together, as the Defender portal offers them. true-positive takes
    multi-staged-attack, malicious-user-activity, compromised-account, malware, phishing,
    unwanted-software or other. informational (expected activity) takes security-testing,
    line-of-business-application, confirmed-activity or other. false-positive takes
    not-malicious, not-enough-data-to-validate or other. not-set takes a classification
    away, and takes no determination.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Needs what assign does.
    """
    found, sort_of = changes.classified(classification, determination)
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        Asked(classification=found, determination=sort_of),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def close(
    ctx: typer.Context,
    classification: AsOption,
    incidents: IdsArgument = None,
    determination: DeterminationOption = None,
    comment: Annotated[
        str | None,
        typer.Option(
            "--comment",
            help="Why they are resolved: the note the portal shows beside the resolution.",
            show_default=False,
        ),
    ] = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Resolve incidents, recording what they were: a classification and its determination.

    The classifications and their determinations are those of classify, and one is always
    given: not-set does not close an incident. --comment is the reason, which the portal
    shows beside the resolution. An incident already resolved as asked is left alone; the
    status command reopens one.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Needs what assign does.
    """
    found, sort_of = changes.classified(classification, determination)
    if found == changes.NOT_SET:
        raise typer.BadParameter(
            "closing an incident records what it was: give a classification", param_hint="--as"
        )
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        Asked(
            status=changes.RESOLVED,
            classification=found,
            determination=sort_of,
            resolving_comment=comment,
        ),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def comment(
    ctx: typer.Context,
    message: Annotated[
        str, typer.Option("--message", "-m", help="The comment.", show_default=False)
    ],
    incidents: IdsArgument = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Add a comment to incidents.

    A comment cannot be taken back once it is made. An incident that has a comment saying
    exactly this already is left alone, so running the command again adds no second one.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Needs what assign does.
    """
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        Asked(comment=message),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def tag(
    ctx: typer.Context,
    incidents: IdsArgument = None,
    add: Annotated[
        list[str] | None,
        typer.Option("--add", help="A tag to give them. Repeatable.", show_default=False),
    ] = None,
    remove: Annotated[
        list[str] | None,
        typer.Option("--remove", help="A tag to take away. Repeatable.", show_default=False),
    ] = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Give incidents tags, or take tags away: the tags people give, not Defender's own.

    A tag is matched as it is written, capitals and all. An incident that has a tag to add
    already, or has not got one to remove, is left alone. Graph takes an incident's tags
    as a whole list, so a tag someone else adds between this reading them and writing them
    is lost.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Needs what assign does.
    """
    _change(
        ctx,
        names(incidents, from_file, column, sheet, where, what="incidents"),
        Asked(add_tags=tuple(add or ()), remove_tags=tuple(remove or ())),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def register(group: typer.Typer) -> None:
    """Add the commands that change incidents to ``group`` (the ``incidents`` commands)."""
    for name, command in (
        ("assign", assign),
        ("status", status),
        ("classify", classify),
        ("close", close),
        ("comment", comment),
        ("tag", tag),
    ):
        group.command(name)(command)


def _change(
    ctx: typer.Context,
    ids: list[str],
    asked: Asked,
    *,
    me: bool = False,
    limit: int,
    write: bool,
    profile: str | None,
    output: Output,
) -> None:
    """Read each incident, say what ``asked`` would change about it, and with ``write``
    change it. Every incident is read before any is changed, so one that cannot be found
    stops the run with nothing changed."""
    runtime = get_runtime(ctx).microsoft
    client = runtime.incidents(runtime.profile(profile))
    if me:
        asked = replace(asked, assigned_to=client.signed_in_user())
    wanted = changes.check(asked)
    found: dict[str, Incident] = {}
    for one in ids:
        incident = client.incident(one, alerts=False)
        # By the id Graph gives it: an incident named twice (7 and 007) is changed once.
        found.setdefault(incident.id, incident)
    plans = [changes.plan(incident, wanted) for incident in found.values()]
    outcomes, stopped = changes.carry_out(client, plans, write=write, limit=limit)
    render.emit(
        output,
        ["ID", "TITLE", "CHANGE", "FROM", "TO", "RESULT"],
        [row for outcome in outcomes for row in _rows(outcome)],
        [_record(outcome) for outcome in outcomes],
    )
    _summarise(outcomes, limit=limit, write=write)
    if stopped is not None:
        raise stopped
    if any(outcome.result == changes.TO_CHANGE or outcome.plan.problem for outcome in outcomes):
        raise typer.Exit(ATTENTION)


def _rows(outcome: Outcome) -> list[list[render.Cell]]:
    """A row for each thing that changes about an incident, or one saying nothing does."""
    incident = outcome.plan.incident
    result: render.Cell = (outcome.result, _COLOURS.get(outcome.result, "yellow"))
    if not outcome.plan.changes:
        return [[incident.id, incident.title, "-", "-", "-", result]]
    rows: list[list[render.Cell]] = []
    for change in outcome.plan.changes:
        before, after = _shown(change.before), _shown(change.after)
        rows.append([incident.id, incident.title, change.field, before, after, result])
    return rows


def _record(outcome: Outcome) -> dict[str, Any]:
    return {
        "id": outcome.plan.incident.id,
        "title": outcome.plan.incident.title,
        "result": outcome.result,
        "changes": [
            {"field": change.field, "from": change.before, "to": change.after}
            for change in outcome.plan.changes
        ],
    }


def _shown(value: Any) -> str:
    """A value before or after a change, as a table shows it."""
    if isinstance(value, list):
        return ", ".join(value) or "-"
    return "-" if value is None else str(value)


def _summarise(outcomes: tuple[Outcome, ...], *, limit: int, write: bool) -> None:
    """Say how many incidents changed, or would, and what stands in the way."""
    results = [outcome.result for outcome in outcomes]
    same = results.count(changes.AS_ASKED)
    for outcome in outcomes:
        if outcome.plan.problem:
            render.warn(
                f"incident {outcome.plan.incident.id} was {outcome.plan.problem}: left alone"
            )
    if write:
        render.note(
            f"changed {results.count(changes.CHANGED)} incident(s); {same} as asked already"
        )
        return
    to_change = results.count(changes.TO_CHANGE)
    render.note(
        f"{to_change} incident(s) to change, {same} as asked already (--write makes the changes)"
    )
    if to_change > limit:
        render.warn(
            f"that is more than one run changes ({limit}): --write would change none "
            "without a higher --max-changes"
        )
