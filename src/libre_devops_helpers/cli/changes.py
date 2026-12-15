"""What the commands that change something share: ``--write`` and ``--max-changes``, the
table of what changed or would, and what is said after it.

A command reads what it was given, plans its changes and carries them out
(``core.changes``), then hands the outcomes to ``report``: a row for each change, a note of
how many, and an exit of 3 when there is still something to change.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, TypeVar

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import changes
from libre_devops_helpers.core.changes import Outcome, Planned
from libre_devops_helpers.core.errors import ApiError

_COLOURS = {
    changes.TO_CHANGE: "yellow",
    changes.CHANGED: "green",
    changes.AS_ASKED: "green",
    changes.FAILED: "red",
    changes.NOT_ATTEMPTED: "yellow",
}

WriteOption = Annotated[
    bool, typer.Option("--write", help="Make the changes, rather than only say which.")
]
MaxChangesOption = Annotated[
    int,
    typer.Option(
        "--max-changes",
        min=1,
        help="The most one run changes. With more than that to change, --write changes none.",
    ),
]

P = TypeVar("P", bound=Planned)


def report(
    output: Output,
    outcomes: Sequence[Outcome[P]],
    *,
    what: str,
    columns: tuple[str, str],
    named: Callable[[P], tuple[str, str]],
    limit: int,
    write: bool,
    stopped: ApiError | None = None,
    waiting: str = "",
    shown: Mapping[str, Callable[[Any], str]] | None = None,
    called: Callable[[P], str] | None = None,
) -> None:
    """Show what became of each plan, say how many changed or would, and end as the run
    did. ``what`` names one of the things changed (``incident``), ``columns`` the two that
    say which it is (``id`` and ``title``), and ``named`` gives those two of a plan.

    ``waiting`` is a result of the feature's own for a change that was asked for and now
    waits on someone (an approver): how many is said, and the run ends as one with
    something still to change does. ``shown`` gives, for a change by its field, how the
    table writes its values when that is not how the JSON has them (a duration, say).
    ``called`` gives what a plan is called in a sentence, when the first of its two names
    alone does not say which it is.

    Raises the error that stopped the changes, once the table has shown how far they got,
    and exits 3 when something is still to change, waits, or could not be changed.
    """
    rows: list[list[render.Cell]] = []
    records: list[dict[str, Any]] = []
    for outcome in outcomes:
        name, title = named(outcome.plan)
        rows += _rows(outcome, name, title, shown or {})
        records.append(
            {
                columns[0]: name,
                columns[1]: title,
                "result": outcome.result,
                "changes": [
                    {"field": change.field, "from": change.before, "to": change.after}
                    for change in outcome.plan.changes
                ],
            }
        )
    headers = [column.upper() for column in columns] + ["CHANGE", "FROM", "TO", "RESULT"]
    render.emit(output, headers, rows, records)
    for outcome in outcomes:
        if outcome.plan.problem:
            name = called(outcome.plan) if called is not None else named(outcome.plan)[0]
            render.warn(f"{what} {name} was {outcome.plan.problem}: left alone")
    _summarise([outcome.result for outcome in outcomes], what=what, limit=limit, write=write)
    # A plan whose problem is that it waits has been warned about above already.
    sent = [one for one in outcomes if one.result == waiting and not one.plan.problem]
    if sent:
        render.note(f"{len(sent)} {what}(s) {waiting}")
    if stopped is not None:
        raise stopped
    if sent or any(one.result == changes.TO_CHANGE or one.plan.problem for one in outcomes):
        raise typer.Exit(ATTENTION)


def _rows(
    outcome: Outcome[P], name: str, title: str, shown: Mapping[str, Callable[[Any], str]]
) -> list[list[render.Cell]]:
    """A row for each thing that changes, or one saying nothing does."""
    result: render.Cell = (outcome.result, _COLOURS.get(outcome.result, "yellow"))
    if not outcome.plan.changes:
        return [[name, title, "-", "-", "-", result]]
    rows: list[list[render.Cell]] = []
    for change in outcome.plan.changes:
        write = shown.get(change.field)
        rows.append(
            [
                name,
                title,
                change.field,
                _shown(change.before, write),
                _shown(change.after, write),
                result,
            ]
        )
    return rows


def _shown(value: Any, write: Callable[[Any], str] | None = None) -> str:
    """A value before or after a change, as a table shows it: by ``write`` when a field
    has its own way."""
    if value is None:
        return "-"
    if write is not None:
        return write(value)
    if isinstance(value, list):
        return ", ".join(value) or "-"
    return str(value)


def _summarise(results: list[str], *, what: str, limit: int, write: bool) -> None:
    """Say how many changed, or would, and what stands in the way."""
    same = results.count(changes.AS_ASKED)
    if write:
        render.note(f"changed {results.count(changes.CHANGED)} {what}(s); {same} as asked already")
        return
    to_change = results.count(changes.TO_CHANGE)
    render.note(
        f"{to_change} {what}(s) to change, {same} as asked already (--write makes the changes)"
    )
    if to_change > limit:
        render.warn(
            f"that is more than one run changes ({limit}): --write would change none "
            "without a higher --max-changes"
        )
