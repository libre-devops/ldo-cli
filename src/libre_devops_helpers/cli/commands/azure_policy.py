"""Azure Policy commands: fetching aliases, and evaluating and testing definitions offline."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.exits import ATTENTION
from libre_devops_helpers.cli.options import (
    OutputOption,
    ProfileOption,
    SortOption,
    UniqueOption,
    get_runtime,
)
from libre_devops_helpers.cli.render import Cell, Output
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.core.util import parse_datetime
from libre_devops_helpers.microsoft.policy import aliases, definitions, testing
from libre_devops_helpers.microsoft.policy.evaluation import Result, Settings, evaluate, step_json
from libre_devops_helpers.microsoft.policy.resources import Resource

policy_app = typer.Typer(
    rich_markup_mode="markdown",
    help="Azure Policy: fetch aliases, and evaluate and test definitions offline.",
    no_args_is_help=True,
)

AliasesOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--aliases",
        metavar="FILE",
        help=f"A file of aliases, as {brand.command('azure policy aliases --save')} writes. "
        "Repeatable.",
        dir_okay=False,
        show_default=False,
    ),
]
NowOption = Annotated[
    str | None,
    typer.Option(
        "--now",
        metavar="TIME",
        help="The time utcNow() gives, such as 2026-12-01T10:00:00Z. Default: now.",
        show_default=False,
    ),
]


def register(azure_app: typer.Typer) -> None:
    """Add the ``policy`` commands to the ``azure`` group."""
    azure_app.add_typer(policy_app, name="policy")


@policy_app.command("aliases")
def aliases_command(
    ctx: typer.Context,
    types: Annotated[
        list[str],
        typer.Argument(
            metavar="TYPE...",
            help="Resource types, such as Microsoft.Storage/storageAccounts, or a provider's "
            "namespace, such as Microsoft.Storage, for all its types.",
        ),
    ],
    save: Annotated[
        Path | None,
        typer.Option(
            "--save",
            metavar="FILE",
            help="Add them to this file (made if missing), for eval and test to read offline, "
            "instead of listing them.",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    profile: ProfileOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """List the aliases of resource types, the names a policy rule reads properties by, or
    save them to a file.

    Each alias reads the property at its path for the latest API version, as Azure does
    when it scans existing resources. The file also records whether each type takes tags
    and a location, which decides what a rule in Indexed mode evaluates. Saving to a file
    that exists replaces the types given and keeps the rest.
    """
    runtime = get_runtime(ctx).microsoft
    catalogue = runtime.policy(runtime.profile(profile)).aliases(types)
    if save is not None:
        existing = aliases.read(save) if save.exists() else aliases.Catalogue()
        aliases.write(save, existing.merged(catalogue))
        count = sum(len(item.aliases) for item in catalogue.types.values())
        render.note(f"saved {len(catalogue)} resource type(s) and {count} alias(es) to {save}")
        return
    rows: list[list[Cell]] = []
    records: list[dict[str, Any]] = []
    for item in catalogue.types.values():
        for alias in item.aliases.values():
            rows.append([item.name, alias.name, alias.path, render.yes_no(alias.modifiable)])
            records.append(
                {
                    "resource_type": item.name,
                    "alias": alias.name,
                    "path": alias.path,
                    "modifiable": alias.modifiable,
                }
            )
    render.emit(output, ["TYPE", "ALIAS", "PATH", "MODIFIABLE"], rows, records)


@policy_app.command("eval")
def eval_command(
    definition_file: Annotated[
        Path,
        typer.Argument(
            metavar="DEFINITION",
            help="The definition: as the portal exports it, its properties, or its rule "
            "alone, in JSON or YAML.",
            dir_okay=False,
        ),
    ],
    resource_file: Annotated[
        str,
        typer.Argument(
            metavar="RESOURCE",
            help="The resource as Resource Manager returns it, a list of them, or az's "
            "value list, in JSON or YAML; - for stdin.",
        ),
    ],
    param: Annotated[
        list[str] | None,
        typer.Option(
            "--param",
            metavar="NAME=VALUE",
            help="A parameter's value: JSON (an array, a number, true) or text. Repeatable.",
            show_default=False,
        ),
    ] = None,
    params_file: Annotated[
        Path | None,
        typer.Option(
            "--params",
            metavar="FILE",
            help="Parameter values in a file: names and values, or Azure's parameter file "
            "shape. --param wins over it.",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    alias_files: AliasesOption = None,
    related_file: Annotated[
        Path | None,
        typer.Option(
            "--related",
            metavar="FILE",
            help="Resources an AuditIfNotExists or DeployIfNotExists effect looks for.",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    explain: Annotated[
        bool,
        typer.Option(
            "--explain",
            help="Show each condition, the value it compared and its result, and the "
            "resource as Append or Modify leaves it (table and JSON).",
        ),
    ] = False,
    now: NowOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Evaluate a policy definition against resources offline: what Azure would do to each.

    The outcome is the effect Azure applies (Deny, Audit, Modify ...), compliant, or
    not_applicable, as Azure decides from the mode, the rule's type, name and kind
    conditions, and the rule itself. A function Azure cannot evaluate is failed, which
    Azure answers by denying the request.

    A rule's aliases are read from --aliases files (fetch them with
    azure policy aliases --save), so nothing is read from Azure.

    Exits 3 when the definition would act on a resource.
    """
    definition = definitions.load(definition_file)
    values = definitions.resolve_parameters(definition, _given(definition, params_file, param))
    settings = Settings(
        values,
        _catalogue(alias_files or []),
        _now(now),
        _resources(related_file) if related_file else [],
        explain=explain,
    )
    results = [evaluate(definition, resource, settings) for resource in _resources(resource_file)]
    render.emit(
        output,
        ["RESOURCE", "TYPE", "EFFECT", "OUTCOME", "REASON"],
        [_result_row(result) for result in results],
        [result.to_json() for result in results],
    )
    if explain and output is Output.TABLE:
        for result in results:
            _explain(result)
    if any(result.acts for result in results):
        raise typer.Exit(ATTENTION)


@policy_app.command("test")
def run_tests(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            metavar="[PATH]...",
            help="Definition files, or folders of them, searched to any depth. "
            "Default: definitions.",
            show_default=False,
        ),
    ] = None,
    tests_folder: Annotated[
        Path,
        typer.Option(
            "--tests", metavar="FOLDER", help="The folder of test files.", file_okay=False
        ),
    ] = Path("tests"),
    case: Annotated[
        str | None,
        typer.Option("--case", help="Only the cases of this name.", show_default=False),
    ] = None,
    alias_files: Annotated[
        list[Path] | None,
        typer.Option(
            "--aliases",
            metavar="FILE",
            help=f"A file of aliases, as {brand.command('azure policy aliases --save')} "
            "writes. Repeatable. Default: aliases.json in the tests folder, when it is there.",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    now: NowOption = None,
    sort: SortOption = None,
    unique: UniqueOption = None,
    output: OutputOption = Output.TABLE,
) -> None:
    """Test policy definitions offline: each case's resource in, the outcome it expects out.

    Each definition's test file (a YAML file of its name under the tests folder) lists
    cases, each a resource as Resource Manager returns it, any parameter values, related
    resources and the outcome expected: an effect, compliant, not_applicable or failed. A
    definition with no tests, and anything wrong in a test file (with its line and column),
    fail too.

    Exits 3 when a case fails.
    """
    found = testing.find_definitions(paths or [Path("definitions")])
    suite = testing.load(found, tests_folder)
    default = tests_folder / "aliases.json"
    files = alias_files if alias_files else ([default] if default.is_file() else [])
    results = list(testing.run(suite, _catalogue(files), now=_now(now), only=case))
    render.emit(
        output,
        ["DEFINITION", "CASE", "EXPECT", "OUTCOME", "RESULT", "DETAIL"],
        [_case_row(result) for result in results],
        [_case_record(result) for result in results],
    )
    failed = [result for result in results if not result.passed]
    render.note(
        f"{len(suite)} definition(s): {len(results) - len(failed)} passed, {len(failed)} failed"
    )
    if failed:
        raise typer.Exit(ATTENTION)


def _given(
    definition: definitions.Definition, params_file: Path | None, pairs: list[str] | None
) -> dict[str, Any]:
    given: dict[str, Any] = {}
    if params_file is not None:
        document, _ = definitions.read_document(read_text(params_file).text, str(params_file))
        given.update(definitions.given_parameters(document, str(params_file)))
    for pair in pairs or []:
        name, equals, text = pair.partition("=")
        if not equals or not name.strip():
            raise InputError(f"--param takes NAME=VALUE, not {pair!r}")
        spec = definition.parameters.get(name.strip())
        given[name.strip()] = definitions.parameter_value(text, spec)
    return given


def _catalogue(paths: list[Path]) -> aliases.Catalogue:
    catalogue = aliases.Catalogue(source=str(paths[0]) if paths else "")
    for path in paths:
        catalogue = catalogue.merged(aliases.read(path))
    return catalogue


def _now(text: str | None) -> datetime:
    if text is None:
        return datetime.now(UTC)
    moment = parse_datetime(text)
    if moment is None:
        raise InputError(
            f"--now takes a date and time, not {text!r}", hint="such as 2026-12-01T10:00:00Z"
        )
    return moment


def _resources(source: str | Path) -> list[Resource]:
    name = str(source)
    text = sys.stdin.read() if name == "-" else read_text(Path(name)).text
    shown = "stdin" if name == "-" else name
    document, _ = definitions.read_document(text, shown)
    if (
        isinstance(document, dict)
        and isinstance(document.get("value"), list)
        and "type" not in document
    ):
        document = document["value"]
    items = document if isinstance(document, list) else [document]
    if not items:
        raise InputError(f"{shown} holds no resources")
    return [
        Resource.from_json(item, source=f"{shown} resource {number + 1}")
        for number, item in enumerate(items)
    ]


def _outcome_cell(result: Result) -> Cell:
    if result.outcome == "compliant":
        return (result.outcome, "green")
    if result.acts:
        return (result.outcome, "red" if result.outcome in ("Deny", "failed") else "yellow")
    return result.outcome


def _result_row(result: Result) -> list[Cell]:
    return [
        result.resource or "-",
        result.resource_type,
        result.effect,
        _outcome_cell(result),
        result.reason,
    ]


def _explain(result: Result) -> None:
    render.echo()
    render.echo(render.title(result.resource or result.resource_type))
    if result.trace:
        rows: list[list[Cell]] = []
        for step in result.trace:
            mark: Cell = ("true", "green") if step.result else ("false", "red")
            value = json.dumps(step.value, separators=(",", ":"))
            # The condition goes last, where a terminal cuts a long one to fit.
            rows.append([step.shown_path, mark, value, step.where, step.condition])
        render.echo(render.table(["STEP", "RESULT", "VALUE", "WHERE", "CONDITION"], rows))
    if result.resource_after is not None:
        render.echo("The resource as it would be:")
        render.echo(json.dumps(result.resource_after, indent=2))


def _case_row(result: testing.CaseResult) -> list[Cell]:
    return [
        result.definition,
        result.case or "-",
        result.expected or "-",
        result.outcome or "-",
        ("pass", "green") if result.passed else ("fail", "red"),
        result.detail,
    ]


def _case_record(result: testing.CaseResult) -> dict[str, Any]:
    return {
        "definition": result.definition,
        "case": result.case or None,
        "expect": result.expected or None,
        "outcome": result.outcome or None,
        "passed": result.passed,
        "detail": result.detail or None,
        "where": result.where or None,
        "trace": [step_json(step) for step in result.result.trace]
        if result.result and not result.passed
        else [],
    }
