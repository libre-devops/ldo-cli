"""Commands that change Jira issues: assign, transition, label and comment.

Each reads the issues named, says what it would change about each, and changes nothing
without ``--write``. What is already as asked is left alone, so a command run twice changes
nothing the second time. ``register`` adds them to the reading commands of ``jira.py``.
"""

from typing import Annotated

import typer

from libre_devops_helpers.atlassian.jira import changes
from libre_devops_helpers.atlassian.jira.changes import Asked, Plan
from libre_devops_helpers.cli.changes import MaxChangesOption, WriteOption, report
from libre_devops_helpers.cli.options import (
    AtlassianProfileOption,
    ColumnOption,
    FromFileOption,
    OutputOption,
    SheetOption,
    SortOption,
    UniqueOption,
    WhereOption,
    get_runtime,
    names,
)
from libre_devops_helpers.cli.render import Output

KeysArgument = Annotated[
    list[str] | None,
    typer.Argument(
        metavar="KEY",
        help='The issues\' keys: "OPS-1,OPS-2", several arguments, or - to read stdin.',
        show_default=False,
    ),
]


def assign(
    ctx: typer.Context,
    issues: KeysArgument = None,
    to: Annotated[
        str | None,
        typer.Option(
            "--to",
            help="Who gets them: the start of their name, or their email, as Jira shows it.",
            show_default=False,
        ),
    ] = None,
    me: Annotated[bool, typer.Option("--me", help="Give them to you.")] = False,
    nobody: Annotated[bool, typer.Option("--nobody", help="Take their assignee away.")] = False,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: AtlassianProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Give issues to someone: a person by name or email (--to), you (--me), or nobody
    (--nobody).

    The person is looked for among those who can be given issues in each issue's project.
    More than one match is refused, with their names: give more of the name. An email
    hidden by its owner's privacy settings is not found by: use the name.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. An issue that person has already is left alone. Jira emails an
    issue's watchers about each change. Needs Assign Issues in the project.
    """
    if sum([to is not None, me, nobody]) != 1:
        raise typer.BadParameter("give one of --to, --me or --nobody")
    if to is not None and not to.strip():
        raise typer.BadParameter("name the person, or use --nobody", param_hint="--to")
    _change(
        ctx,
        names(issues, from_file, column, sheet, where, what="issues"),
        Asked(me=True) if me else Asked(assignee=to or ""),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def transition(
    ctx: typer.Context,
    to: Annotated[
        str,
        typer.Option("--to", help="The status to move them to, by its name.", show_default=False),
    ],
    issues: KeysArgument = None,
    via: Annotated[
        str | None,
        typer.Option(
            "--via",
            help="The transition to take, by its name, when more than one leads there.",
            show_default=False,
        ),
    ] = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: AtlassianProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Move issues to a status, by the transition their workflow has for it.

    Which statuses an issue can reach depends on its project's workflow and on where it
    stands. When none of its transitions leads to the status, the run is refused, naming
    those it has; when several do, name the one to take with --via. A transition whose
    screen will not go without a field (a resolution, say) is refused too: make that move
    in Jira.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. An issue in that status already is left alone. Jira emails an
    issue's watchers about each change. Needs Transition Issues in the project.
    """
    _change(
        ctx,
        names(issues, from_file, column, sheet, where, what="issues"),
        Asked(status=to, via=via),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def label(
    ctx: typer.Context,
    issues: KeysArgument = None,
    add: Annotated[
        list[str] | None,
        typer.Option("--add", help="A label to give them. Repeatable.", show_default=False),
    ] = None,
    remove: Annotated[
        list[str] | None,
        typer.Option("--remove", help="A label to take away. Repeatable.", show_default=False),
    ] = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: AtlassianProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Give issues labels, or take labels away.

    A label is one word, matched as it is written, capitals and all. An issue that has a
    label to add already, or has not got one to remove, is left alone. Each label is added
    or removed on its own, so a label someone else adds meanwhile is kept.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Jira emails an issue's watchers about each change. Needs Edit
    Issues in the project.
    """
    _change(
        ctx,
        names(issues, from_file, column, sheet, where, what="issues"),
        Asked(add_labels=tuple(add or ()), remove_labels=tuple(remove or ())),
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
    issues: KeysArgument = None,
    from_file: FromFileOption = None,
    column: ColumnOption = None,
    sheet: SheetOption = None,
    where: WhereOption = None,
    max_changes: MaxChangesOption = changes.MAX_CHANGES,
    write: WriteOption = False,
    profile: AtlassianProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Add a comment to issues, as plain text.

    Each line of the comment is a paragraph: no Markdown is read, and blank lines and the
    spaces around a line are dropped. An issue that has a comment saying exactly this
    already is left alone, so running the command again adds no second one. A comment is
    sent once: after a timeout it is not sent again, in case it was taken.

    Without --write this only says what it would change, and exits 3 when there is
    something to change. Jira emails an issue's watchers about each comment. Needs Add
    Comments in the project.
    """
    _change(
        ctx,
        names(issues, from_file, column, sheet, where, what="issues"),
        Asked(comment=message),
        limit=max_changes,
        write=write,
        profile=profile,
        output=output,
    )


def register(group: typer.Typer) -> None:
    """Add the commands that change issues to ``group`` (the ``jira`` commands)."""
    for name, command in (
        ("assign", assign),
        ("transition", transition),
        ("label", label),
        ("comment", comment),
    ):
        group.command(name)(command)


def _change(
    ctx: typer.Context,
    keys: list[str],
    asked: Asked,
    *,
    limit: int,
    write: bool,
    profile: str | None,
    output: Output,
) -> None:
    """Read each issue, say what ``asked`` would change about it, and with ``write`` change
    it. Every issue is read before any is changed, so one that cannot be found, or cannot
    be changed as asked, stops the run with nothing changed."""
    atlassian = get_runtime(ctx).atlassian
    client = atlassian.jira(atlassian.profile(profile))
    plans = changes.read(client, keys, asked)
    outcomes, stopped = changes.carry_out(client, plans, write=write, limit=limit)
    report(
        output,
        outcomes,
        what="issue",
        columns=("key", "summary"),
        named=_named,
        limit=limit,
        write=write,
        stopped=stopped,
    )


def _named(planned: Plan) -> tuple[str, str]:
    """The two things that say which issue a plan is for."""
    return planned.issue.key, planned.issue.summary
