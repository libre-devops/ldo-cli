"""Running a Logic App definition offline: ``eval``, which shows what each action produced."""

import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import OutputOption, SortOption, UniqueOption
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps import (
    EvaluationError,
    Step,
    action_nodes,
    load,
    simulate,
)
from libre_devops_helpers.microsoft.logicapps.timestamps import parse_timestamp


def register(app: typer.Typer) -> None:
    """Add ``eval`` to ``app``."""
    app.command("eval")(evaluate)


_STATUS_COLOURS = {"Succeeded": "green", "Failed": "red", "TimedOut": "red", "Skipped": "yellow"}


def evaluate(
    file: Annotated[Path, typer.Argument(help="The definition to run offline.")],
    trigger: Annotated[
        Path | None,
        typer.Option("--trigger", help="A JSON file holding the trigger body.", dir_okay=False),
    ] = None,
    parameters: Annotated[
        Path | None,
        typer.Option(
            "--parameters",
            help="A JSON file of parameter values, over the definition's own.",
            dir_okay=False,
        ),
    ] = None,
    mock: Annotated[
        list[str] | None,
        typer.Option(
            "--mock",
            help="NAME=FILE: the result action NAME gives instead of running. The file "
            "holds a JSON object (status, outputs), or a list of them, one per run. "
            "Repeatable.",
            show_default=False,
        ),
    ] = None,
    show: Annotated[
        list[str] | None,
        typer.Option("--show", help="Only this action's steps. Repeatable.", show_default=False),
    ] = None,
    now: Annotated[
        str | None,
        typer.Option(
            "--now",
            help="The time utcNow() gives, ISO 8601 (2026-01-31T09:00:00Z). Without it, "
            "utcNow() is an error, so a run gives the same output every time.",
            show_default=False,
        ),
    ] = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Run a definition offline and show what each action produced, step by step.

    Expressions are evaluated as strictly as the engine does. Calls out (Http,
    ApiConnection, Workflow) need a --mock, which can also say the call Failed, to run
    the failure path. Exits 3 on the first expression a real run would fail on, naming
    the action.
    """
    document = load(file)
    names = {node.name for node in action_nodes(document.actions)}
    for name in show or ():
        if name not in names:
            raise InputError(f"no action called {name!r} in {file}")
    values = _json_file(parameters) if parameters else {}
    if not isinstance(values, dict):
        raise InputError(f"{parameters} holds {type(values).__name__}, not an object of values")
    try:
        run = simulate(
            document,
            trigger=_json_file(trigger) if trigger else None,
            parameters=values,
            mocks=dict(_mock(item) for item in mock or ()),
            now=_now(now),
        )
    except EvaluationError as exc:
        render.error(str(exc), exc.hint)
        raise typer.Exit(ATTENTION) from None
    steps = [step for step in run.steps if not show or _step_name(step) in show]
    render.emit(
        output,
        ["ACTION", "TYPE", "STATUS", "INPUTS", "OUTPUTS"],
        [
            [
                step.action,
                step.type,
                (step.status, _STATUS_COLOURS.get(step.status)),
                _shown(step.inputs),
                _shown(step.outputs),
            ]
            for step in steps
        ],
        [_record(step) for step in steps],
    )
    render.note(f"{len(run.steps)} step(s): the run {run.status}")


def _record(step: Step) -> dict[str, Any]:
    return {
        "action": step.action,
        "type": step.type,
        "status": step.status,
        "inputs": step.inputs,
        "outputs": step.outputs,
    }


def _mock(item: str) -> tuple[str, list[Any]]:
    """``NAME=FILE`` as the action's name and its results, one per run."""
    name, separator, path = item.partition("=")
    if not separator or not name or not path:
        raise typer.BadParameter(f"--mock takes NAME=FILE, not {item!r}")
    results = _json_file(Path(path))
    if isinstance(results, dict):
        results = [results]
    if not results or not all(isinstance(result, dict) for result in results):
        raise InputError(
            f"{path} must hold a result object, or a list of them",
            hint='a result looks like {"status": "Succeeded", "outputs": {"body": {}}}',
        )
    return name, results


def _now(text: str | None) -> datetime | None:
    if text is None:
        return None
    try:
        return parse_timestamp(text)
    except ValueError as exc:
        raise typer.BadParameter(f"--now: {exc}") from None


def _json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from None
    except ValueError as exc:
        raise InputError(f"{path} is not JSON: {exc}") from None


def _step_name(step: Step) -> str:
    return step.action.rsplit("/", 1)[-1]


def _shown(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value)
